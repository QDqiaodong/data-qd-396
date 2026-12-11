"""Recoverable rolling archive for the optional archive mode.

The store keeps the current 512-record read window plus the complete record
sets pinned by each reader's single outstanding page, together with the
durable byte-stream resume state of the four fixed devices (d0..d3).

Durability uses two files:

* ``archive.state`` is a compacted, checksummed snapshot that is atomically
  replaced whenever the append journal grows past a size threshold.
* ``archive.journal`` is an append-only log of every committed change; each
  commit is one buffered write followed by an fsync, so steady-state writes
  stay proportional to the committed bytes instead of rewriting the whole
  retained window on every request.

A journal file carries a token in its header; every snapshot records the
token of the journal that follows it.  A journal whose token does not match
the snapshot is a stale file left by a crash during compaction and is
ignored and reset.  A torn append at the tail of a journal is truncated on
startup.

Commits use two locks: ``_commit_lock`` serializes writers and their journal
ordering, while ``_state_lock`` guards the in-memory view.  The blocking
journal write/fsync runs without holding ``_state_lock``; the in-memory state
is advanced only after the durable write succeeds.  An online write that
fails after accepting part of its bytes (e.g. ENOSPC) therefore leaves the
store indistinguishable from the request never having run: the torn journal
tail is truncated and no id, window record, page or resume state changes.
Read-only management calls (``peek``) take only ``_state_lock`` and are never
blocked by an in-flight disk write.

The ``fault`` attribute (and, for service subprocesses, the ``ARCHIVE_FAULT``
environment variable) is a deterministic fault-injection seam used by the
test suite: a fault commits the configured number of full journal appends,
then the next commit writes only a prefix of its payload and raises the
configured OSError, optionally blocking until a gate file appears.  It is
inert unless explicitly armed.
"""

from __future__ import annotations

import errno
import fcntl
import json
import os
import secrets
import struct
import threading
import time
import zlib
from dataclasses import dataclass
from typing import Callable, Dict, List, Optional, Tuple

WINDOW_SIZE = 512
MAX_PAGE_COUNT = 256
READERS = ("a", "b")
VALID_DELIMITERS = (0, 10, 30)
MAX_RECORD_BYTES = 1024
MAX_OFFSET = (1 << 63) - 1

# The four fixed resume devices, ordered by name.
RESUME_DEVICES = ("d0", "d1", "d2", "d3")

# Compact once the journal exceeds this size.  The retained quiescent state
# is one snapshot plus at most one threshold-sized journal; with the worst
# case (~1.05 MiB snapshot of 1024 max-size records plus resume state) this
# stays below the 1.75 MiB directory budget while keeping write amplification
# low on hot windows.
COMPACT_THRESHOLD = 512 * 1024

STATE_FILENAME = "archive.state"
TEMP_FILENAME = "archive.state.tmp"
LOCK_FILENAME = "archive.lock"
JOURNAL_FILENAME = "archive.journal"
JOURNAL_TEMP_FILENAME = "archive.journal.tmp"

MAGIC = b"ARCV0001"
JOURNAL_MAGIC = b"ARCJ0001"
FORMAT_VERSION = 2
LEGACY_FORMAT_VERSION = 1
INITIAL_JOURNAL_TOKEN = 1

# Journal entry tags.
TAG_PROFILE = 1
TAG_RECORDS = 2
TAG_PAGE = 3
TAG_ACK = 4
TAG_RESUME = 5


class ArchiveError(RuntimeError):
    """Raised when archive input or persisted state is invalid."""


@dataclass
class _Fault:
    """Deterministic journal-write fault used by the test suite.

    ``fail_commit`` counts one fsync'd journal append per commit.  The
    ``fail_commit``-th commit is injected with a short write followed by the
    configured OSError; ``partial_bytes`` (< payload length) is how much of
    that payload reaches the file first.  For two-phase control, ``arrived``
    names a file created once the faulting write is about to block (the store
    no longer holds its state lock at that point), and ``gate`` names a file
    the write waits for before performing the partial write and raising.
    Tests create ``gate`` to release the blocked request.  Either path may be
    omitted.
    """

    fail_commit: int
    partial_bytes: int = 1
    error: int = errno.ENOSPC
    gate: Optional[str] = None
    arrived: Optional[str] = None
    committed: int = 0

    @staticmethod
    def from_environment() -> Optional["_Fault"]:
        encoded = os.environ.get("ARCHIVE_FAULT")
        if not encoded:
            return None
        try:
            fields = dict(
                part.split("=", 1) for part in encoded.split(",") if part
            )
            fault = _Fault(
                fail_commit=int(fields["fail"]),
                partial_bytes=int(fields.get("partial", "1")),
                error=int(fields.get("errno", str(errno.ENOSPC))),
                gate=fields.get("gate"),
                arrived=fields.get("arrived"),
            )
        except (ValueError, KeyError) as error:
            raise ArchiveError("invalid ARCHIVE_FAULT configuration") from error
        return fault


@dataclass(frozen=True)
class ArchivedRecord:
    record_id: int
    generation: int
    data: bytes


@dataclass
class ReaderPage:
    token: str
    reader: str
    start: int
    count: int
    record_ids: List[int]


@dataclass
class ResumeState:
    """Durable state of one fixed resume device."""

    offset: int = 0
    active: Optional[Tuple[int, int]] = None
    pending: bytes = b""
    discard: bool = False
    last_offset: Optional[int] = None
    last_data: Optional[bytes] = None
    last_reply: Optional[dict] = None


class _ByteWriter:
    def __init__(self) -> None:
        self.buffer = bytearray()

    def u8(self, value: int) -> "_ByteWriter":
        self.buffer.extend(struct.pack(">B", value))
        return self

    def u16(self, value: int) -> "_ByteWriter":
        self.buffer.extend(struct.pack(">H", value))
        return self

    def u32(self, value: int) -> "_ByteWriter":
        self.buffer.extend(struct.pack(">I", value))
        return self

    def u64(self, value: int) -> "_ByteWriter":
        self.buffer.extend(struct.pack(">Q", value))
        return self

    def blob(self, value: bytes) -> "_ByteWriter":
        self.u32(len(value))
        self.buffer.extend(value)
        return self

    def bytes(self) -> bytes:
        return bytes(self.buffer)


class _ByteReader:
    def __init__(self, data: bytes) -> None:
        self.data = data
        self.position = 0

    def take(self, size: int) -> bytes:
        if size < 0 or self.position + size > len(self.data):
            raise ArchiveError("truncated archive state")
        value = self.data[self.position:self.position + size]
        self.position += size
        return value

    def u8(self) -> int:
        return struct.unpack(">B", self.take(1))[0]

    def u16(self) -> int:
        return struct.unpack(">H", self.take(2))[0]

    def u32(self) -> int:
        return struct.unpack(">I", self.take(4))[0]

    def u64(self) -> int:
        return struct.unpack(">Q", self.take(8))[0]


# --------------------------------------------------------------------------- #
# Snapshot (de)serialization
# --------------------------------------------------------------------------- #

def _write_pages(writer: _ByteWriter, pages: Dict[str, ReaderPage]) -> None:
    writer.u32(len(READERS))
    for reader in READERS:
        page = pages.get(reader)
        if page is None:
            writer.u8(0)
            continue
        writer.u8(1)
        writer.u8(ord(reader))
        token = page.token.encode("ascii")
        if len(token) > 65535:
            raise ArchiveError("page token is too long")
        writer.u16(len(token))
        writer.buffer.extend(token)
        writer.u64(page.start)
        writer.u16(page.count)
        writer.u32(len(page.record_ids))
        for record_id in page.record_ids:
            writer.u64(record_id)


def _read_pages(reader: _ByteReader) -> Dict[str, ReaderPage]:
    page_count = reader.u32()
    pages: Dict[str, ReaderPage] = {}
    for _ in range(page_count):
        present = reader.u8()
        if not present:
            continue
        reader_code = reader.u8()
        try:
            reader_name = chr(reader_code)
        except ValueError as error:
            raise ArchiveError("invalid persisted reader") from error
        if reader_name not in READERS:
            raise ArchiveError("invalid persisted reader")
        token_length = reader.u16()
        token = reader.take(token_length).decode("ascii")
        start = reader.u64()
        count = reader.u16()
        id_count = reader.u32()
        record_ids = [reader.u64() for _ in range(id_count)]
        if reader_name in pages:
            raise ArchiveError("duplicate persisted reader page")
        pages[reader_name] = ReaderPage(
            token=token,
            reader=reader_name,
            start=start,
            count=count,
            record_ids=record_ids,
        )
    return pages


def _write_resume(writer: _ByteWriter,
                  resume: Dict[str, ResumeState]) -> None:
    writer.u32(len(RESUME_DEVICES))
    for name in RESUME_DEVICES:
        state = resume[name]
        writer.u8(len(name))
        writer.buffer.extend(name.encode("ascii"))
        writer.u64(state.offset)
        if state.active is None:
            writer.u8(0)
        else:
            writer.u8(1)
            writer.u32(state.active[0])
            writer.u8(state.active[1])
        writer.blob(state.pending)
        writer.u8(1 if state.discard else 0)
        if state.last_offset is None or state.last_data is None or \
                state.last_reply is None:
            writer.u8(0)
            continue
        writer.u8(1)
        writer.u64(state.last_offset)
        writer.blob(state.last_data)
        writer.blob(json.dumps(state.last_reply,
                               separators=(",", ":")).encode("ascii"))


def _read_resume(reader: _ByteReader) -> Dict[str, ResumeState]:
    device_count = reader.u32()
    resume: Dict[str, ResumeState] = {}
    for _ in range(device_count):
        name_length = reader.u8()
        name = reader.take(name_length).decode("ascii")
        if name not in RESUME_DEVICES or name in resume:
            raise ArchiveError("invalid persisted resume device")
        offset = reader.u64()
        if offset > MAX_OFFSET:
            raise ArchiveError("persisted resume offset out of range")
        if reader.u8():
            generation = reader.u32()
            delimiter = reader.u8()
            if delimiter not in VALID_DELIMITERS:
                raise ArchiveError("invalid persisted delimiter")
            active: Optional[Tuple[int, int]] = (generation, delimiter)
        else:
            active = None
        pending = reader.take(reader.u32())
        if len(pending) > MAX_RECORD_BYTES:
            raise ArchiveError("persisted partial record exceeds 1024 bytes")
        discard = bool(reader.u8())
        last_offset = last_data = last_reply = None
        if reader.u8():
            last_offset = reader.u64()
            if last_offset > MAX_OFFSET:
                raise ArchiveError("persisted last request offset out of range")
            last_data = reader.take(reader.u32())
            if not last_data or len(last_data) > MAX_RECORD_BYTES * 2:
                raise ArchiveError("invalid persisted last request data")
            reply_bytes = reader.take(reader.u32())
            try:
                last_reply = json.loads(reply_bytes.decode("ascii"))
            except (ValueError, UnicodeDecodeError) as error:
                raise ArchiveError("invalid persisted last reply") from error
            if not isinstance(last_reply, dict):
                raise ArchiveError("invalid persisted last reply")
        if active is None and (pending or discard):
            raise ArchiveError("inconsistent persisted framer state")
        resume[name] = ResumeState(
            offset=offset,
            active=active,
            pending=pending,
            discard=discard,
            last_offset=last_offset,
            last_data=last_data,
            last_reply=last_reply,
        )
    for name in RESUME_DEVICES:
        resume.setdefault(name, ResumeState())
    return resume


def serialize_state(
    journal_token: int,
    next_id: int,
    profile: Tuple[int, int],
    records: Dict[int, ArchivedRecord],
    pages: Dict[str, ReaderPage],
    resume: Dict[str, ResumeState],
) -> bytes:
    writer = _ByteWriter()
    writer.buffer.extend(MAGIC)
    writer.u16(FORMAT_VERSION)
    writer.u64(journal_token)
    writer.u64(next_id)
    writer.u32(profile[0])
    writer.u8(profile[1])

    writer.u32(len(records))
    for record_id in sorted(records):
        record = records[record_id]
        writer.u64(record.record_id)
        writer.u32(record.generation)
        writer.blob(record.data)

    _write_pages(writer, pages)
    _write_resume(writer, resume)

    payload = writer.bytes()
    checksum = zlib.crc32(payload) & 0xFFFFFFFF
    return payload + struct.pack(">I", checksum)


def _read_core(reader: _ByteReader):
    next_id = reader.u64()
    generation = reader.u32()
    delimiter = reader.u8()
    if delimiter not in VALID_DELIMITERS:
        raise ArchiveError("invalid persisted delimiter")
    if next_id < 1:
        raise ArchiveError("invalid persisted next id")

    record_count = reader.u32()
    records: Dict[int, ArchivedRecord] = {}
    for _ in range(record_count):
        record_id = reader.u64()
        record_generation = reader.u32()
        length = reader.u32()
        if length > MAX_RECORD_BYTES:
            raise ArchiveError("persisted record exceeds 1024 bytes")
        record_data = reader.take(length)
        if record_id in records:
            raise ArchiveError("duplicate persisted record id")
        records[record_id] = ArchivedRecord(
            record_id=record_id,
            generation=record_generation,
            data=record_data,
        )
    return next_id, (generation, delimiter), records


def _validate_pages(pages: Dict[str, ReaderPage],
                    records: Dict[int, ArchivedRecord]) -> None:
    for page in pages.values():
        if page.reader not in READERS or not page.token:
            raise ArchiveError("invalid persisted page")
        if not 1 <= page.count <= MAX_PAGE_COUNT:
            raise ArchiveError("invalid persisted page count")
        if not page.record_ids or len(page.record_ids) > page.count:
            raise ArchiveError("invalid persisted page ids")
        if page.record_ids != list(range(page.start,
                                         page.start + len(page.record_ids))):
            raise ArchiveError("non-contiguous persisted page")
        for record_id in page.record_ids:
            if record_id not in records:
                raise ArchiveError("persisted page references missing record")


def deserialize_state(
    data: bytes,
) -> Tuple[int, int, Tuple[int, int], Dict[int, ArchivedRecord],
           Dict[str, ReaderPage], Dict[str, ResumeState]]:
    if len(data) < len(MAGIC) + 4:
        raise ArchiveError("archive state is too short")
    expected_checksum = struct.unpack(">I", data[-4:])[0]
    payload = data[:-4]
    actual_checksum = zlib.crc32(payload) & 0xFFFFFFFF
    if actual_checksum != expected_checksum:
        raise ArchiveError("archive state checksum mismatch")

    reader = _ByteReader(payload)
    if reader.take(len(MAGIC)) != MAGIC:
        raise ArchiveError("bad archive state magic")
    version = reader.u16()
    if version not in (LEGACY_FORMAT_VERSION, FORMAT_VERSION):
        raise ArchiveError(f"unsupported archive state version {version}")

    if version == LEGACY_FORMAT_VERSION:
        # The original format had no journal token and no resume section;
        # upgraded state starts with an empty resume registry.
        journal_token = 0
        next_id, profile, records = _read_core(reader)
        pages = _read_pages(reader)
        resume = {name: ResumeState() for name in RESUME_DEVICES}
    else:
        journal_token = reader.u64()
        next_id, profile, records = _read_core(reader)
        pages = _read_pages(reader)
        resume = _read_resume(reader)

    if reader.position != len(payload):
        raise ArchiveError("trailing bytes in archive state")
    _validate_pages(pages, records)

    return journal_token, next_id, profile, records, pages, resume


# --------------------------------------------------------------------------- #
# Journal (de)serialization
# --------------------------------------------------------------------------- #

def _journal_entry(tag: int, payload: bytes) -> bytes:
    return struct.pack(">I", len(payload) + 1) + tag.to_bytes(1, "big") + payload


def _profile_entry(profile: Tuple[int, int]) -> bytes:
    writer = _ByteWriter()
    writer.u32(profile[0]).u8(profile[1])
    return _journal_entry(TAG_PROFILE, writer.bytes())


def _records_entry(new_records: List[ArchivedRecord]) -> bytes:
    writer = _ByteWriter()
    writer.u32(len(new_records))
    for record in new_records:
        writer.u64(record.record_id)
        writer.u32(record.generation)
        writer.blob(record.data)
    return _journal_entry(TAG_RECORDS, writer.bytes())


def _page_entry(page: ReaderPage) -> bytes:
    writer = _ByteWriter()
    writer.u8(ord(page.reader))
    token = page.token.encode("ascii")
    writer.u16(len(token))
    writer.buffer.extend(token)
    writer.u64(page.start)
    writer.u16(page.count)
    writer.u32(len(page.record_ids))
    for record_id in page.record_ids:
        writer.u64(record_id)
    return _journal_entry(TAG_PAGE, writer.bytes())


def _ack_entry(reader: str) -> bytes:
    return _journal_entry(TAG_ACK, bytes((ord(reader),)))


def _resume_entry(name: str, state: ResumeState) -> bytes:
    writer = _ByteWriter()
    writer.u8(len(name))
    writer.buffer.extend(name.encode("ascii"))
    writer.u64(state.offset)
    if state.active is None:
        writer.u8(0)
    else:
        writer.u8(1)
        writer.u32(state.active[0])
        writer.u8(state.active[1])
    writer.blob(state.pending)
    writer.u8(1 if state.discard else 0)
    if state.last_offset is None or state.last_data is None or \
            state.last_reply is None:
        writer.u8(0)
    else:
        writer.u8(1)
        writer.u64(state.last_offset)
        writer.blob(state.last_data)
        writer.blob(json.dumps(state.last_reply,
                               separators=(",", ":")).encode("ascii"))
    return _journal_entry(TAG_RESUME, writer.bytes())


class _JournalReader(_ByteReader):
    def entries(self):
        while self.position < len(self.data):
            if self.position + 4 > len(self.data):
                raise ArchiveError("truncated journal entry header")
            (length,) = struct.unpack(
                ">I", self.data[self.position:self.position + 4]
            )
            if length < 1 or self.position + 4 + length > len(self.data):
                raise ArchiveError("truncated journal entry")
            tag = self.data[self.position + 4]
            payload = self.data[self.position + 5:self.position + 4 + length]
            self.position += 4 + length
            yield tag, payload


class ArchiveStore:
    """Thread-safe durable archive and per-reader page coordinator."""

    def __init__(self, directory: str):
        self.directory = os.path.abspath(directory)
        os.makedirs(self.directory, exist_ok=True)

        self.state_path = os.path.join(self.directory, STATE_FILENAME)
        self.temp_path = os.path.join(self.directory, TEMP_FILENAME)
        self.lock_path = os.path.join(self.directory, LOCK_FILENAME)
        self.journal_path = os.path.join(self.directory, JOURNAL_FILENAME)
        self.journal_temp_path = os.path.join(
            self.directory, JOURNAL_TEMP_FILENAME
        )

        # An exclusive flock prevents two service processes from opening the
        # same archive directory.  It is released by the kernel on exit, even
        # when the service is killed with SIGKILL.
        self._file_lock = os.open(
            self.lock_path, os.O_RDWR | os.O_CREAT, 0o600
        )
        try:
            fcntl.flock(self._file_lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as error:
            os.close(self._file_lock)
            raise ArchiveError(
                f"archive directory is already in use: {self.directory}"
            ) from error

        self._state_lock = threading.RLock()
        self._commit_lock = threading.Lock()
        # Total number of fsynced journal appends for this process; backs the
        # deterministic fault-injection ordinals.
        self._commits_done = 0
        self.fault: Optional[_Fault] = _Fault.from_environment()
        self._remove_temp_files()

        snapshot_token = 0
        have_snapshot = False
        if os.path.exists(self.state_path):
            with open(self.state_path, "rb") as state_file:
                state_data = state_file.read()
            (
                snapshot_token,
                self.next_id,
                self.profile,
                self.records,
                self.pages,
                self.resume,
            ) = deserialize_state(state_data)
            have_snapshot = True
        else:
            self.next_id = 1
            self.profile = (0, 10)
            self.records: Dict[int, ArchivedRecord] = {}
            self.pages: Dict[str, ReaderPage] = {}
            self.resume = {
                name: ResumeState() for name in RESUME_DEVICES
            }

        self.journal_token, self._journal_bytes = self._open_journal(
            snapshot_token, have_snapshot
        )
        # Set when a compaction has replaced the snapshot but could not reset
        # the journal (e.g. ENOSPC); the next successful write retries it.
        self._pending_reset_token: Optional[int] = None

    # ------------------------------------------------------------------ #
    # Startup / journal handling
    # ------------------------------------------------------------------ #

    def _remove_temp_files(self) -> None:
        for path in (self.temp_path, self.journal_temp_path):
            try:
                os.unlink(path)
            except FileNotFoundError:
                pass
            except OSError:
                # A stale temp file is harmless; the atomic state remains the
                # committed source.  Do not fail startup because of cleanup.
                pass

    def _journal_header(self, token: int) -> bytes:
        return JOURNAL_MAGIC + struct.pack(">Q", token)

    def _write_new_journal(self, token: int) -> None:
        header = self._journal_header(token)
        fd = os.open(
            self.journal_temp_path,
            os.O_WRONLY | os.O_CREAT | os.O_TRUNC,
            0o600,
        )
        try:
            os.write(fd, header)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(self.journal_temp_path, self.journal_path)
        self._fsync_directory()

    def _open_journal(self, snapshot_token: int, have_snapshot: bool):
        if not os.path.exists(self.journal_path):
            token = snapshot_token if have_snapshot else INITIAL_JOURNAL_TOKEN
            self._write_new_journal(token)
            return token, len(self._journal_header(token))

        with open(self.journal_path, "rb") as journal_file:
            journal_data = journal_file.read()
        header_length = len(JOURNAL_MAGIC) + 8
        if len(journal_data) < header_length or \
                journal_data[:len(JOURNAL_MAGIC)] != JOURNAL_MAGIC:
            raise ArchiveError("bad archive journal magic")
        token = struct.unpack(">Q", journal_data[len(JOURNAL_MAGIC):header_length])[0]

        if have_snapshot and token != snapshot_token:
            # A crash between snapshot replacement and journal reset: the
            # snapshot already covers every entry in this stale journal.
            self._write_new_journal(snapshot_token)
            return snapshot_token, header_length

        valid_length = header_length
        try:
            reader = _JournalReader(journal_data[header_length:])
            for tag, payload in reader.entries():
                self._apply_journal_entry(tag, payload)
                valid_length = header_length + reader.position
        except ArchiveError:
            # A torn tail from a crash mid-append: keep the committed prefix.
            with open(self.journal_path, "r+b") as journal_file:
                journal_file.truncate(valid_length)
                journal_file.flush()
                os.fsync(journal_file.fileno())
        self._prune_locked()
        return token, valid_length

    def _apply_journal_entry(self, tag: int, payload: bytes) -> None:
        reader = _ByteReader(payload)
        if tag == TAG_PROFILE:
            generation = reader.u32()
            delimiter = reader.u8()
            if delimiter not in VALID_DELIMITERS:
                raise ArchiveError("invalid journal profile")
            self.profile = (generation, delimiter)
        elif tag == TAG_RECORDS:
            count = reader.u32()
            for _ in range(count):
                record_id = reader.u64()
                generation = reader.u32()
                length = reader.u32()
                data = reader.take(length)
                if length > MAX_RECORD_BYTES:
                    raise ArchiveError("journal record exceeds 1024 bytes")
                self.records[record_id] = ArchivedRecord(
                    record_id=record_id, generation=generation, data=data
                )
                if record_id >= self.next_id:
                    self.next_id = record_id + 1
        elif tag == TAG_PAGE:
            reader_name = chr(reader.u8())
            if reader_name not in READERS:
                raise ArchiveError("invalid journal page")
            token_length = reader.u16()
            token = reader.take(token_length).decode("ascii")
            start = reader.u64()
            count = reader.u16()
            id_count = reader.u32()
            record_ids = [reader.u64() for _ in range(id_count)]
            self.pages[reader_name] = ReaderPage(
                token=token,
                reader=reader_name,
                start=start,
                count=count,
                record_ids=record_ids,
            )
        elif tag == TAG_ACK:
            reader_name = chr(reader.u8())
            self.pages.pop(reader_name, None)
        elif tag == TAG_RESUME:
            name_length = reader.u8()
            name = reader.take(name_length).decode("ascii")
            if name not in RESUME_DEVICES:
                raise ArchiveError("invalid journal resume device")
            offset = reader.u64()
            active = None
            if reader.u8():
                active = (reader.u32(), reader.u8())
            pending = reader.take(reader.u32())
            discard = bool(reader.u8())
            last_offset = last_data = last_reply = None
            if reader.u8():
                last_offset = reader.u64()
                last_data = reader.take(reader.u32())
                last_reply = json.loads(reader.take(reader.u32()).decode("ascii"))
            self.resume[name] = ResumeState(
                offset=offset,
                active=active,
                pending=pending,
                discard=discard,
                last_offset=last_offset,
                last_data=last_data,
                last_reply=last_reply,
            )
        else:
            raise ArchiveError("unknown journal entry tag")
        if reader.position != len(payload):
            raise ArchiveError("trailing bytes in journal entry")

    @property
    def profile_snapshot(self) -> Tuple[int, int]:
        with self._state_lock:
            return self.profile

    def resume_states(self) -> Dict[str, ResumeState]:
        with self._state_lock:
            return dict(self.resume)

    def worker_initial_snapshot(self) -> Dict[str, object]:
        generation, delimiter = self.profile_snapshot
        return {"profile": [generation, delimiter], "sessions": {}}

    def close(self) -> None:
        # Take the writer lock so no commit is mid-flight while the flock is
        # released.
        with self._commit_lock:
            try:
                fcntl.flock(self._file_lock, fcntl.LOCK_UN)
            except OSError:
                pass
            try:
                os.close(self._file_lock)
            except OSError:
                pass

    def _fsync_directory(self) -> None:
        directory_fd = os.open(self.directory, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)

    # ------------------------------------------------------------------ #
    # Commit path
    # ------------------------------------------------------------------ #

    def _journal_write_all(self, fd: int, payload: bytes,
                           fault: Optional[_Fault]) -> None:
        """Write ``payload`` to ``fd`` or fail after a partial write.

        On success every payload byte is written.  A configured fault writes
        only a prefix (the torn tail is truncated by the caller) and raises
        the configured OSError, after optionally blocking on a gate so tests
        can observe the committed state while the request is still in flight.
        """
        if (
            fault is not None
            and self._commits_done + 1 == fault.fail_commit
            and fault.partial_bytes < len(payload)
        ):
            # Signal that the in-flight commit has reached the disk boundary
            # with no state lock held, then optionally wait for the test to
            # release the gate so it can observe the committed view first.
            if fault.arrived is not None:
                with open(fault.arrived, "w"):
                    pass
            if fault.gate is not None:
                while not os.path.exists(fault.gate):
                    time.sleep(0.01)
            if fault.partial_bytes:
                os.write(fd, payload[:fault.partial_bytes])
                os.fsync(fd)
            raise OSError(fault.error, os.strerror(fault.error))

        written = 0
        while written < len(payload):
            chunk = os.write(fd, payload[written:])
            if not chunk:
                raise OSError(errno.EIO, "short journal write")
            written += chunk

    def _append_payload(self, payload: bytes,
                        fault: Optional[_Fault]) -> None:
        """Durably append one commit's payload, never mutating state on error.

        The blocking write/fsync runs under ``_commit_lock`` but without
        ``_state_lock`` so read-only management calls stay responsive.  A
        failed append is followed by truncating the journal back to its
        pre-commit length; the in-memory view is advanced by the caller only
        once this returns.
        """
        fd = os.open(self.journal_path, os.O_WRONLY | os.O_APPEND)
        try:
            try:
                self._journal_write_all(fd, payload, fault)
                os.fsync(fd)
            except OSError:
                # Discard whatever prefix of the failed commit landed.  If
                # this healing write also fails the next startup truncates
                # the same torn tail because it cannot parse as an entry.
                try:
                    os.ftruncate(fd, self._journal_bytes)
                    os.fsync(fd)
                except OSError:
                    pass
                raise
        finally:
            os.close(fd)
        # Count every durable append so ``fail_commit`` names a stable global
        # commit ordinal even when the fault is armed partway through a run.
        self._commits_done += 1
        if fault is not None:
            fault.committed = self._commits_done
        self._journal_bytes += len(payload)

    def _maybe_compact(self, force: bool = False) -> None:
        """Snapshot-compact the journal, tolerating a half-finished attempt.

        Runs under ``_commit_lock`` only.  If the snapshot replacement
        succeeds but the journal reset fails (typically ENOSPC), the snapshot
        already contains every previously committed record and a later write
        retries the reset; no committed data is lost.
        """
        if not force and self._journal_bytes < COMPACT_THRESHOLD:
            return
        with self._state_lock:
            new_token = self.journal_token + 1
            state_data = serialize_state(
                new_token,
                self.next_id,
                self.profile,
                self.records,
                self.pages,
                self.resume,
            )
        fd = os.open(
            self.temp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600
        )
        try:
            with os.fdopen(fd, "wb", closefd=True) as temp_file:
                temp_file.write(state_data)
                temp_file.flush()
                os.fsync(temp_file.fileno())
            os.replace(self.temp_path, self.state_path)
            self._fsync_directory()
        except BaseException:
            try:
                os.unlink(self.temp_path)
            except FileNotFoundError:
                pass
            raise

        # The snapshot now claims the new token.  Reset the journal to match;
        # if that fails the pending reset is retried by the next write, and a
        # crash here is healed on startup via the snapshot/journal tokens.
        try:
            self._write_new_journal(new_token)
        except OSError:
            self._pending_reset_token = new_token
            return
        with self._state_lock:
            self.journal_token = new_token
            self._journal_bytes = len(self._journal_header(new_token))
            self._pending_reset_token = None

    def _transaction(self, build, apply):
        """Serialize a durable writer transaction.

        ``build`` runs under ``_state_lock`` against the committed view and
        returns ``(entries, apply_callable, result)``; the durable append and
        any compaction run without ``_state_lock``; ``apply`` advances the
        in-memory state only after the journal is fsynced.  Any failure leaves
        the store exactly at its pre-request state.
        """
        with self._commit_lock:
            with self._state_lock:
                entries, apply_change, result = build()
            if not entries:
                with self._state_lock:
                    apply_change()
                return result
            self._append_payload(b"".join(entries), self.fault)
            with self._state_lock:
                apply_change()
            # Post-commit disk maintenance never fails an already-durable
            # request.  While a half-finished compaction is pending, new
            # appends keep landing in the old-token journal; once the disk
            # recovers, a fresh current-state compaction folds them into a new
            # snapshot before that journal is replaced, so no committed entry
            # is ever discarded.
            self._maintain_journal()
            return result

    def _maintain_journal(self) -> None:
        if self._pending_reset_token is not None:
            try:
                # Probe whether journal replacement works again.  If it does,
                # compact from the live state (capturing every append made
                # since the stalled snapshot) instead of using its stale
                # token; if the disk is still full, leave everything in place.
                self._maybe_compact(force=True)
            except OSError:
                return
        else:
            try:
                self._maybe_compact()
            except OSError:
                # The commit itself already succeeded; leave compaction for a
                # later write or the next startup.
                pass

    def _window_first_locked(self) -> int:
        # next_id is one past the latest committed id.  The most recent 512
        # ids are next_id-512 .. next_id-1 when that range is non-empty.
        return max(1, self.next_id - WINDOW_SIZE)

    def _prune_locked(self) -> None:
        if not self.records:
            return
        keep = set(range(self._window_first_locked(), self.next_id))
        for page in self.pages.values():
            keep.update(page.record_ids)
        for record_id in list(self.records):
            if record_id not in keep:
                del self.records[record_id]

    def commit_profile(self, profile: Tuple[int, int]) -> None:
        if profile[1] not in VALID_DELIMITERS:
            raise ArchiveError("invalid delimiter")

        def build():
            if profile == self.profile:
                return [], (lambda: None), None
            entry = _profile_entry(profile)

            def apply_change():
                self.profile = profile

            return [entry], apply_change, None

        self._transaction(build, None)

    @staticmethod
    def _decoded_records(records: List[dict]):
        """Decode a worker record list into (generation, data) pairs."""
        decoded = []
        for item in records:
            if not isinstance(item, dict) or "error" in item:
                continue
            generation = item.get("generation")
            record_hex = item.get("record")
            if type(generation) is not int or not isinstance(record_hex, str):
                continue
            try:
                record_data = bytes.fromhex(record_hex)
            except ValueError as error:
                raise ArchiveError(
                    "worker produced non-hex record bytes"
                ) from error
            decoded.append((generation, record_data))
        return decoded

    def commit_device_result(self, result: object) -> object:
        """Commit a worker result and attach archive_ids to feed results.

        The supplied result is never mutated on a failed commit, so the same
        request can be retried unchanged once the disk fault is cleared.
        """
        if not isinstance(result, dict):
            return result

        # Successful reload results are exactly {generation, delimiter}.
        if (
            "error" not in result
            and "records" not in result
            and type(result.get("generation")) is int
            and type(result.get("delimiter")) is int
            and result["delimiter"] in VALID_DELIMITERS
        ):
            profile = (result["generation"], result["delimiter"])
            self.commit_profile(profile)
            return result

        records = result.get("records")
        if not isinstance(records, list):
            return result

        decoded = self._decoded_records(records)

        def build():
            base_next_id = self.next_id
            archive_ids: List[int] = []
            new_records: List[ArchivedRecord] = []
            for index, (generation, record_data) in enumerate(decoded):
                record_id = base_next_id + index
                archived = ArchivedRecord(
                    record_id=record_id,
                    generation=generation,
                    data=record_data,
                )
                new_records.append(archived)
                archive_ids.append(record_id)

            committed = dict(result)
            committed["archive_ids"] = archive_ids

            if not new_records:
                return [], (lambda: None), committed

            def apply_change():
                self.next_id = base_next_id + len(new_records)
                self.records.update(
                    {archived.record_id: archived for archived in new_records}
                )
                self._prune_locked()

            return [_records_entry(new_records)], apply_change, committed

        return self._transaction(build, None)

    def commit_resume_write(
        self,
        name: str,
        records: List[dict],
        next_offset: int,
        active: Optional[Tuple[int, int]],
        pending: bytes,
        discard: bool,
        last_offset: int,
        last_data: bytes,
        reply_factory: Callable[[List[int]], dict],
    ) -> dict:
        """Commit one advancing resume_feed request atomically.

        Record numbering, the device's new byte position / framer state and
        the remembered last reply land in one fsynced journal commit.  A
        failed commit changes nothing, so the identical request retries from
        the pre-request position after the disk fault is cleared.
        """
        if name not in RESUME_DEVICES:
            raise ArchiveError("invalid resume device")
        decoded = self._decoded_records(records)

        def build():
            base_next_id = self.next_id
            archive_ids = [
                base_next_id + index for index in range(len(decoded))
            ]
            new_records = [
                ArchivedRecord(
                    record_id=record_id,
                    generation=generation,
                    data=record_data,
                )
                for record_id, (generation, record_data) in zip(
                    archive_ids, decoded
                )
            ]
            reply = reply_factory(archive_ids)
            state = ResumeState(
                offset=next_offset,
                active=active,
                pending=pending,
                discard=discard,
                last_offset=last_offset,
                last_data=last_data,
                last_reply=reply,
            )

            def apply_change():
                if new_records:
                    self.next_id = base_next_id + len(new_records)
                    self.records.update(
                        {arch.record_id: arch for arch in new_records}
                    )
                self.resume[name] = state
                self._prune_locked()

            entries: List[bytes] = []
            if new_records:
                entries.append(_records_entry(new_records))
            entries.append(_resume_entry(name, state))
            return entries, apply_change, reply

        return self._transaction(build, None)

    def unfinished_resume_devices(self) -> List[str]:
        """Fixed devices not sitting on a record boundary, sorted by name."""
        with self._state_lock:
            return [
                name
                for name in RESUME_DEVICES
                if self.resume[name].active is not None
            ]

    # ------------------------------------------------------------------ #
    # Reader pages
    # ------------------------------------------------------------------ #

    @staticmethod
    def validate_read_arguments(reader: object, start: object,
                                count: object) -> None:
        if reader not in READERS:
            raise ArchiveError("reader must be 'a' or 'b'")
        if type(start) is not int or isinstance(start, bool) or start < 1:
            raise ArchiveError("start must be a positive integer")
        if type(count) is not int or isinstance(count, bool):
            raise ArchiveError("count must be an integer from 1 to 256")
        if not 1 <= count <= MAX_PAGE_COUNT:
            raise ArchiveError("count must be from 1 to 256")

    @staticmethod
    def validate_peek_arguments(start: object, count: object) -> None:
        if type(start) is not int or isinstance(start, bool) or start < 1:
            raise ArchiveError("start must be a positive integer")
        if type(count) is not int or isinstance(count, bool):
            raise ArchiveError("count must be an integer from 1 to 256")
        if not 1 <= count <= MAX_PAGE_COUNT:
            raise ArchiveError("count must be from 1 to 256")

    @staticmethod
    def _record_response(record: ArchivedRecord) -> Dict[str, object]:
        return {
            "id": record.record_id,
            "generation": record.generation,
            "record": record.data.hex(),
        }

    def _page_response_locked(self, page: ReaderPage) -> Dict[str, object]:
        try:
            records = [
                self._record_response(self.records[record_id])
                for record_id in page.record_ids
            ]
        except KeyError as error:
            raise ArchiveError("page record was pruned") from error
        return {"page": page.token, "records": records}

    def read_page(self, reader: object, start: object,
                  count: object) -> Dict[str, object]:
        self.validate_read_arguments(reader, start, count)
        assert isinstance(reader, str)
        assert isinstance(start, int)
        assert isinstance(count, int)

        with self._state_lock:
            current_page = self.pages.get(reader)
            if current_page is not None:
                # An outstanding page is immutable for this reader.  Repeated
                # valid reads return its original token and complete records,
                # even after the ids leave the rolling window.
                return self._page_response_locked(current_page)

            window_first = self._window_first_locked()
            latest_id = self.next_id - 1
            if start < window_first:
                return {"error": "archive gap", "first": window_first}
            if start > latest_id:
                return {"page": None, "records": []}

            end_id = min(latest_id, start + count - 1)
            record_ids = list(range(start, end_id + 1))
            missing = [rid for rid in record_ids if rid not in self.records]
            if missing:
                raise ArchiveError(f"missing archived records: {missing[:3]}")

            token = secrets.token_hex(16)
            page = ReaderPage(
                token=token,
                reader=reader,
                start=start,
                count=count,
                record_ids=record_ids,
            )

        def build():
            def apply_change():
                self.pages[reader] = page
                self._prune_locked()

            return [_page_entry(page)], apply_change, None

        self._transaction(build, None)
        with self._state_lock:
            return self._page_response_locked(page)

    def ack_page(self, reader: object, page_token: object) -> Dict[str, object]:
        if reader not in READERS or not isinstance(page_token, str) or not page_token:
            return {"error": "unknown page"}

        with self._state_lock:
            current_page = self.pages.get(reader)
            if (
                current_page is None
                or not secrets.compare_digest(current_page.token, page_token)
            ):
                # Deliberately do not look up the token in the other reader's
                # page: an other-reader token must not release anything.
                return {"error": "unknown page"}

        def build():
            def apply_change():
                self.pages.pop(reader, None)
                self._prune_locked()

            return [_ack_entry(reader)], apply_change, None

        self._transaction(build, None)
        return {"acked": True}

    def peek(self, start: object, count: object) -> Dict[str, object]:
        """Read-only view of the committed window without pinning a page.

        Takes only ``_state_lock`` and performs no journal I/O, so it answers
        even while a writer is blocked on a disk call.  An in-flight, not yet
        committed write is invisible: its ids do not appear and previously
        visible ids are never reported as a gap.
        """
        self.validate_peek_arguments(start, count)
        assert isinstance(start, int)
        assert isinstance(count, int)

        with self._state_lock:
            window_first = self._window_first_locked()
            latest_id = self.next_id - 1
            if start < window_first:
                return {"error": "archive gap", "first": window_first}
            if start > latest_id:
                return {"records": []}
            end_id = min(latest_id, start + count - 1)
            records = []
            for record_id in range(start, end_id + 1):
                try:
                    record = self.records[record_id]
                except KeyError as error:
                    raise ArchiveError(
                        f"missing archived records: {[record_id]}"
                    ) from error
                records.append(self._record_response(record))
            return {"records": records}
