"""Recoverable rolling archive for the optional archive mode.

The store keeps the current 512-record read window plus the complete record
sets pinned by each reader's single outstanding page, together with the
durable byte-stream resume state of the four fixed devices (d0..d3).

Durability uses three files:

* ``archive.state`` is a compacted, checksummed metadata snapshot that is
  atomically replaced whenever the append journal grows past a size threshold.
* ``archive.data.N`` holds the record bytes; a snapshot names the live data
  file by token and a new one is atomically switched in on compaction or on a
  redaction.  Keeping content out of the snapshot keeps the metadata small and
  lets a redaction destroy a byte range without rewriting the whole store.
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

A redaction journals the selected ids together with their data-file ranges,
then zeroes those ranges before the request completes.  If the wipe does not
finish (a fault, or a kill right after the journal fsync), the recorded
ranges are replayed on the next startup so no recoverable copy survives.
Resume state retains only a SHA-256 digest of the last request and a
content-free reply skeleton, so record bytes are never stored twice.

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
import hashlib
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
MAX_REDACT_IDS = 32

# The four fixed resume devices, ordered by name.
RESUME_DEVICES = ("d0", "d1", "d2", "d3")

# Compact once the journal exceeds this size.  Record *content* lives in a
# separate, atomically switched data file, so a journal entry for a new
# record is only a handful of metadata bytes.  The retained quiescent state
# is the live record data (at most ~1.05 MiB), one snapshot (metadata only)
# and at most one threshold-sized journal, staying below the 1.75 MiB
# directory budget while keeping write amplification low on hot windows.
COMPACT_THRESHOLD = 400 * 1024
# Rewrite the data file (dropping bytes of pruned records) once it grows past
# this size.  The maximum live payload is 1024 max-size records (~1.05 MiB),
# so this leaves room for the snapshot and journal inside the budget.
DATA_COMPACT_BYTES = 1_200_000

STATE_FILENAME = "archive.state"
TEMP_FILENAME = "archive.state.tmp"
LOCK_FILENAME = "archive.lock"
JOURNAL_FILENAME = "archive.journal"
JOURNAL_TEMP_FILENAME = "archive.journal.tmp"
DATA_PREFIX = "archive.data."

MAGIC = b"ARCV0001"
JOURNAL_MAGIC = b"ARCJ0001"
FORMAT_VERSION = 4
LEGACY_FORMAT_VERSION = 1
RESUME_FORMAT_VERSION = 2
V3_FORMAT_VERSION = 3
INITIAL_JOURNAL_TOKEN = 1
INITIAL_DATA_TOKEN = 1

# Journal entry tags.
TAG_PROFILE = 1
TAG_RECORDS = 2        # legacy: record bytes embedded in the entry
TAG_PAGE = 3
TAG_ACK = 4
TAG_RESUME = 5         # legacy: last request bytes / reply embedded
TAG_RECORD_REFS = 6    # v3: ids, generations and data-file offsets
TAG_RESUME_V3 = 7
TAG_REDACT = 8
TAG_RECORD_REFS_V4 = 9  # v4: as v6 plus a per-record content digest
TAG_REPAIR = 10        # repair of one damaged record (id only; bytes are
                       # written directly to the data file, never journaled)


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


@dataclass
class ArchivedRecord:
    record_id: int
    generation: int
    data: Optional[bytes]
    # Location of the (possibly already wiped) bytes inside the data file.
    # ``offset == -1`` marks a record read from a legacy snapshot/journal whose
    # bytes were stored inline and have not yet been relocated.
    offset: int = -1
    length: int = 0
    redacted: bool = False
    # SHA-256 of the record's original confirmed bytes.  ``None`` only occurs
    # for records inherited from a pre-v4 snapshot that has not been rewritten
    # yet; such records cannot be checked until the store next compacts.
    digest: Optional[bytes] = None
    # Derived at load/repair time by comparing the data-file bytes with
    # ``digest``; never itself persisted.  A damaged record keeps its id,
    # generation, position and ordering and is delivered as ``record: null``
    # with ``damaged: true`` until an exact repair restores it.
    damaged: bool = False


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
    # Only a digest of the last request is retained; the raw bytes would be a
    # recoverable copy of any record content they once carried.
    last_digest: Optional[bytes] = None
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


def _skeletonize_reply(reply: dict) -> dict:
    """Replace inline record content in a legacy reply with ``None`` slots.

    The bytes are read back from the archive on replay, so an upgraded store
    never retains a second copy of record content in its resume state.
    """
    records = reply.get("records")
    ids = reply.get("archive_ids")
    if not isinstance(records, list) or not isinstance(ids, list):
        return reply
    skeleton = dict(reply)
    skeleton["records"] = [
        dict(item) if isinstance(item, dict) and "error" in item else None
        for item in records
    ]
    return skeleton


def _write_resume(writer: _ByteWriter,
                  resume: Dict[str, ResumeState]) -> None:
    """V3 resume section: the last request is kept only as a SHA-256 digest."""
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
        if state.last_offset is None or state.last_digest is None or \
                state.last_reply is None:
            writer.u8(0)
            continue
        writer.u8(1)
        writer.u64(state.last_offset)
        writer.blob(state.last_digest)
        writer.blob(json.dumps(state.last_reply,
                               separators=(",", ":")).encode("ascii"))


def _read_resume(reader: _ByteReader,
                 legacy: bool = False) -> Dict[str, ResumeState]:
    """Read a resume section.

    ``legacy`` selects the v2 layout, where the last request bytes were
    stored verbatim; they are reduced to a digest on load so the upgraded
    store never retains a recoverable copy.
    """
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
        last_offset = last_digest = last_reply = None
        if reader.u8():
            last_offset = reader.u64()
            if last_offset > MAX_OFFSET:
                raise ArchiveError("persisted last request offset out of range")
            if legacy:
                last_data = reader.take(reader.u32())
                if not last_data or len(last_data) > MAX_RECORD_BYTES * 2:
                    raise ArchiveError("invalid persisted last request data")
                last_digest = hashlib.sha256(last_data).digest()
            else:
                last_digest = reader.take(reader.u32())
                if len(last_digest) != 32:
                    raise ArchiveError("invalid persisted last request digest")
            reply_bytes = reader.take(reader.u32())
            try:
                last_reply = json.loads(reply_bytes.decode("ascii"))
            except (ValueError, UnicodeDecodeError) as error:
                raise ArchiveError("invalid persisted last reply") from error
            if not isinstance(last_reply, dict):
                raise ArchiveError("invalid persisted last reply")
            last_reply = _skeletonize_reply(last_reply)
        if active is None and (pending or discard):
            raise ArchiveError("inconsistent persisted framer state")
        resume[name] = ResumeState(
            offset=offset,
            active=active,
            pending=pending,
            discard=discard,
            last_offset=last_offset,
            last_digest=last_digest,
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
    data_token: int = 0,
    redacted_any: bool = False,
) -> bytes:
    writer = _ByteWriter()
    writer.buffer.extend(MAGIC)
    writer.u16(FORMAT_VERSION)
    writer.u64(journal_token)
    writer.u64(data_token)
    writer.u64(next_id)
    writer.u32(profile[0])
    writer.u8(profile[1])
    writer.u8(1 if redacted_any else 0)

    writer.u32(len(records))
    for record_id in sorted(records):
        record = records[record_id]
        writer.u64(record.record_id)
        writer.u32(record.generation)
        writer.u64(record.offset)
        writer.u32(record.length)
        writer.u8(1 if record.redacted else 0)
        if record.digest is None:
            writer.u8(0)
        else:
            writer.u8(1)
            writer.buffer.extend(record.digest)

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


def _read_core_v3(reader: _ByteReader):
    """Read v3 metadata records whose bytes live in the data file."""
    next_id = reader.u64()
    generation = reader.u32()
    delimiter = reader.u8()
    if delimiter not in VALID_DELIMITERS:
        raise ArchiveError("invalid persisted delimiter")
    if next_id < 1:
        raise ArchiveError("invalid persisted next id")
    redacted_any = bool(reader.u8())

    record_count = reader.u32()
    records: Dict[int, ArchivedRecord] = {}
    for _ in range(record_count):
        record_id = reader.u64()
        record_generation = reader.u32()
        offset = reader.u64()
        length = reader.u32()
        redacted = bool(reader.u8())
        if length > MAX_RECORD_BYTES:
            raise ArchiveError("persisted record exceeds 1024 bytes")
        if record_id in records:
            raise ArchiveError("duplicate persisted record id")
        records[record_id] = ArchivedRecord(
            record_id=record_id,
            generation=record_generation,
            data=None,
            offset=offset,
            length=length,
            redacted=redacted,
        )
    return next_id, (generation, delimiter), records, redacted_any


def _read_core_v4(reader: _ByteReader):
    """Read v4 records: v3 metadata plus a per-record content digest."""
    next_id = reader.u64()
    generation = reader.u32()
    delimiter = reader.u8()
    if delimiter not in VALID_DELIMITERS:
        raise ArchiveError("invalid persisted delimiter")
    if next_id < 1:
        raise ArchiveError("invalid persisted next id")
    redacted_any = bool(reader.u8())

    record_count = reader.u32()
    records: Dict[int, ArchivedRecord] = {}
    for _ in range(record_count):
        record_id = reader.u64()
        record_generation = reader.u32()
        offset = reader.u64()
        length = reader.u32()
        redacted = bool(reader.u8())
        if length > MAX_RECORD_BYTES:
            raise ArchiveError("persisted record exceeds 1024 bytes")
        if record_id in records:
            raise ArchiveError("duplicate persisted record id")
        digest = None
        if reader.u8():
            digest = reader.take(32)
        records[record_id] = ArchivedRecord(
            record_id=record_id,
            generation=record_generation,
            data=None,
            offset=offset,
            length=length,
            redacted=redacted,
            digest=digest,
        )
    return next_id, (generation, delimiter), records, redacted_any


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
    (journal_token, _data_token, next_id, profile, records, pages, resume,
     _redacted_any) = deserialize_state_v3(data)
    return journal_token, next_id, profile, records, pages, resume


def deserialize_state_v3(
    data: bytes,
):
    """Parse any supported snapshot version.

    Returns ``(journal_token, data_token, next_id, profile, records, pages,
    resume)``.  For v1/v2 snapshots the record bytes are embedded; they are
    returned with ``data`` set and will be copied into the new data file when
    the store first writes.
    """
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
    if version not in (LEGACY_FORMAT_VERSION, RESUME_FORMAT_VERSION,
                       V3_FORMAT_VERSION, FORMAT_VERSION):
        raise ArchiveError(f"unsupported archive state version {version}")

    data_token = 0
    redacted_any = False
    if version == LEGACY_FORMAT_VERSION:
        # The original format had no journal token and no resume section;
        # upgraded state starts with an empty resume registry.
        journal_token = 0
        next_id, profile, records = _read_core(reader)
        pages = _read_pages(reader)
        resume = {name: ResumeState() for name in RESUME_DEVICES}
    elif version == RESUME_FORMAT_VERSION:
        journal_token = reader.u64()
        next_id, profile, records = _read_core(reader)
        pages = _read_pages(reader)
        resume = _read_resume(reader, legacy=True)
    elif version == V3_FORMAT_VERSION:
        journal_token = reader.u64()
        data_token = reader.u64()
        next_id, profile, records, redacted_any = _read_core_v3(reader)
        pages = _read_pages(reader)
        resume = _read_resume(reader)
    else:
        journal_token = reader.u64()
        data_token = reader.u64()
        next_id, profile, records, redacted_any = _read_core_v4(reader)
        pages = _read_pages(reader)
        resume = _read_resume(reader)

    if reader.position != len(payload):
        raise ArchiveError("trailing bytes in archive state")
    _validate_pages(pages, records)

    return (journal_token, data_token, next_id, profile, records, pages,
            resume, redacted_any)


# --------------------------------------------------------------------------- #
# Journal (de)serialization
# --------------------------------------------------------------------------- #

def _journal_entry(tag: int, payload: bytes) -> bytes:
    return struct.pack(">I", len(payload) + 1) + tag.to_bytes(1, "big") + payload


def _profile_entry(profile: Tuple[int, int]) -> bytes:
    writer = _ByteWriter()
    writer.u32(profile[0]).u8(profile[1])
    return _journal_entry(TAG_PROFILE, writer.bytes())


def _record_refs_entry(new_records: List[ArchivedRecord]) -> bytes:
    """V3 record entry: metadata only, bytes already live in the data file."""
    writer = _ByteWriter()
    writer.u32(len(new_records))
    for record in new_records:
        writer.u64(record.record_id)
        writer.u32(record.generation)
        writer.u64(record.offset)
        writer.u32(record.length)
    return _journal_entry(TAG_RECORD_REFS, writer.bytes())


def _record_refs_v4_entry(new_records: List[ArchivedRecord]) -> bytes:
    """V4 record entry: v3 metadata plus each record's content digest.

    The digest is what lets a restart detect equal-length on-disk corruption
    without trusting the (possibly also damaged) record bytes themselves.
    """
    writer = _ByteWriter()
    writer.u32(len(new_records))
    for record in new_records:
        if record.digest is None:
            raise ArchiveError("v4 record entry requires a content digest")
        writer.u64(record.record_id)
        writer.u32(record.generation)
        writer.u64(record.offset)
        writer.u32(record.length)
        writer.buffer.extend(record.digest)
    return _journal_entry(TAG_RECORD_REFS_V4, writer.bytes())


def _repair_entry(record_id: int) -> bytes:
    """Repair marker: the restored bytes live only in the data file.

    Recording the id (never the content) keeps redaction guarantees: a crash
    after this entry commits re-detects either intact bytes (healthy) or
    mismatched bytes (still damaged), and no repaired plaintext is ever
    recoverable from the journal.
    """
    writer = _ByteWriter()
    writer.u64(record_id)
    return _journal_entry(TAG_REPAIR, writer.bytes())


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


def _redact_entry(record_ids: List[int],
                  ranges: Optional[Dict[int, Tuple[int, int]]] = None) -> bytes:
    """Redaction entry: ids plus the data-file ranges to wipe.

    Recording the ranges makes recovery able to finish a wipe even if the
    redacted record is pruned from the retained set before the process is
    killed again.
    """
    writer = _ByteWriter()
    writer.u32(len(record_ids))
    for record_id in record_ids:
        writer.u64(record_id)
        offset, length = (ranges or {}).get(record_id, (0, 0))
        writer.u64(offset)
        writer.u32(length)
    return _journal_entry(TAG_REDACT, writer.bytes())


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
    if state.last_offset is None or state.last_digest is None or \
            state.last_reply is None:
        writer.u8(0)
    else:
        writer.u8(1)
        writer.u64(state.last_offset)
        writer.blob(state.last_digest)
        writer.blob(json.dumps(state.last_reply,
                               separators=(",", ":")).encode("ascii"))
    return _journal_entry(TAG_RESUME_V3, writer.bytes())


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
        loaded_data_token = 0
        if os.path.exists(self.state_path):
            with open(self.state_path, "rb") as state_file:
                state_data = state_file.read()
            (
                snapshot_token,
                loaded_data_token,
                self.next_id,
                self.profile,
                self.records,
                self.pages,
                self.resume,
                self._redacted_any,
            ) = deserialize_state_v3(state_data)
            have_snapshot = True
        else:
            self.next_id = 1
            self.profile = (0, 10)
            self.records: Dict[int, ArchivedRecord] = {}
            self.pages: Dict[str, ReaderPage] = {}
            self.resume = {
                name: ResumeState() for name in RESUME_DEVICES
            }
            self._redacted_any = False

        self._data_token = loaded_data_token
        self._live_data = bytearray(
            self._load_data_file(loaded_data_token)
            if loaded_data_token else b""
        )
        self._data_size = len(self._live_data)
        # Byte ranges named by redaction journal entries whose physical wipe
        # may not have completed before the previous process was killed.
        self._pending_wipes: List[Tuple[int, int]] = []

        self.journal_token, self._journal_bytes = self._open_journal(
            snapshot_token, have_snapshot
        )
        # Journal replay may have added records referencing the data file.
        self._hydrate_locked()

        # Set when a compaction has replaced the snapshot but could not reset
        # the journal (e.g. ENOSPC); the next successful write retries it.
        self._pending_reset_token: Optional[int] = None

        # Any data file not named by the current snapshot is a leftover from an
        # interrupted compaction and may still hold redacted bytes.
        self._remove_stale_data_files()

        if not have_snapshot or self._data_token == 0:
            # Fresh archive, or an upgrade from a v1/v2 snapshot whose records
            # carried inline bytes.  Normalize to the externalized v3 layout
            # (a data file plus a snapshot naming it) before serving.
            self._normalize_layout()
        elif self._needs_digest_upgrade_locked():
            # A v3 (or older journal-replayed) archive opened for the first
            # time by the damage-aware code.  Give every retained record a
            # digest and switch the snapshot to v4 before serving, so an
            # archive this version has opened is protected even if it is
            # closed again without any new write.
            self._upgrade_digests()
            # The upgrade only rewrites metadata; a redaction whose physical
            # wipe was interrupted still has to finish against the same data
            # file, so run the usual recovery afterwards.
            self._finish_redactions_locked()
        else:
            # A redaction may have committed its journal entry just before a
            # crash, before its bytes were wiped.  Complete that wipe now so
            # no recoverable copy survives recovery.
            self._finish_redactions_locked()

    def _needs_digest_upgrade_locked(self) -> bool:
        return any(record.digest is None
                   for record in self.records.values())

    def _upgrade_digests(self) -> None:
        """Attach content digests and rewrite the snapshot in v4 form.

        The live data file, its token and every record offset stay
        untouched; only metadata is rewritten and the journal is reset to
        the new snapshot token.
        """
        with self._state_lock:
            for record in self.records.values():
                if record.digest is not None:
                    continue
                if record.redacted:
                    record.digest = hashlib.sha256(b"").digest()
                    continue
                body = record.data if record.data is not None else b""
                record.digest = hashlib.sha256(bytes(body)).digest()
                record.damaged = False
        # A forced metadata compaction serializes through the commit lock and
        # atomically swaps snapshot and journal; no record bytes move.
        self._maybe_compact(force=True, allow_data_rewrite=False)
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

    def _data_path(self, token: int) -> str:
        return os.path.join(self.directory, f"{DATA_PREFIX}{token}")

    def _load_data_file(self, token: int) -> bytes:
        if token == 0:
            return b""
        path = self._data_path(token)
        if not os.path.exists(path):
            return b""
        with open(path, "rb") as data_file:
            return data_file.read()

    def _remove_stale_data_files(self) -> None:
        live = self._data_path(self._data_token) if self._data_token else None
        try:
            names = os.listdir(self.directory)
        except OSError:
            return
        for name in names:
            if not name.startswith(DATA_PREFIX):
                continue
            path = os.path.join(self.directory, name)
            if path == live:
                continue
            try:
                os.unlink(path)
            except OSError:
                pass

    def _hydrate_locked(self) -> None:
        """Attach data-file bytes to metadata-only records.

        Every record that carries a content digest is checked against the
        bytes currently held in the data file.  Equal-length (or any other)
        corruption therefore makes itself known on every restart and after
        every data-file rewrite: the record stays at its own id/position but
        is flagged ``damaged`` and never hands unverified bytes out as the
        original record.
        """
        for record in self.records.values():
            if record.redacted:
                record.data = None
                record.damaged = False
                continue
            if record.data is not None:
                # Inline bytes from a legacy v1/v2 snapshot: trust until the
                # layout normalisation gives the record a digest.
                record.damaged = False
                continue
            if record.offset < 0:
                continue
            start = record.offset
            end = start + record.length
            if end > len(self._live_data):
                raise ArchiveError("persisted record offset out of range")
            body = bytes(self._live_data[start:end])
            record.data = body
            if record.digest is not None:
                record.damaged = (
                    hashlib.sha256(body).digest() != record.digest
                )
            else:
                record.damaged = False

    def _finish_redactions_locked(self) -> None:
        """Physically wipe every pending redacted byte range, durably."""
        ranges = list(self._pending_wipes)
        self._pending_wipes = []
        for record in self.records.values():
            if record.redacted and record.offset >= 0 and record.length:
                ranges.append((record.offset, record.length))
        if not ranges:
            return
        self._zero_ranges(ranges)

    def _normalize_layout(self) -> None:
        """Create the externalised data file and a matching v3 snapshot.

        Used for a brand-new archive and for upgrading a v1/v2 snapshot whose
        records carried inline bytes.  After this the live state always names
        a data file, which redaction and record appends rely on.
        """
        with self._state_lock:
            new_data_token = INITIAL_DATA_TOKEN
            new_journal_token = self.journal_token + 1
            packed = bytearray()
            for record_id in sorted(self.records):
                record = self.records[record_id]
                if record.redacted:
                    # Redacted content stays physically absent.
                    record.offset = len(packed)
                    record.length = 0
                    if record.digest is None:
                        record.digest = hashlib.sha256(b"").digest()
                    continue
                body = record.data or b""
                record.offset = len(packed)
                record.length = len(body)
                # The v4 layout always carries a digest, so upgraded legacy
                # records gain protection as part of the normalisation.
                record.digest = hashlib.sha256(body).digest()
                record.damaged = False
                packed.extend(body)
            state_data = serialize_state(
                new_journal_token,
                self.next_id,
                self.profile,
                self.records,
                self.pages,
                self.resume,
                data_token=new_data_token,
                redacted_any=self._redacted_any,
            )
        self._write_data_file(new_data_token, bytes(packed))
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
        self._write_new_journal(new_journal_token)
        with self._state_lock:
            self._data_token = new_data_token
            self._live_data = bytearray(packed)
            self._data_size = len(self._live_data)
            self.journal_token = new_journal_token
            self._journal_bytes = len(self._journal_header(new_journal_token))
            self._pending_reset_token = None
            # The freshly packed file contains no redacted byte ranges.
            self._pending_wipes = []
        self._remove_stale_data_files()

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
            # Legacy inline-bytes entry from a pre-v3 journal.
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
        elif tag == TAG_RECORD_REFS:
            count = reader.u32()
            for _ in range(count):
                record_id = reader.u64()
                generation = reader.u32()
                offset = reader.u64()
                length = reader.u32()
                if length > MAX_RECORD_BYTES:
                    raise ArchiveError("journal record exceeds 1024 bytes")
                self.records[record_id] = ArchivedRecord(
                    record_id=record_id, generation=generation,
                    data=None, offset=offset, length=length,
                )
                if record_id >= self.next_id:
                    self.next_id = record_id + 1
        elif tag == TAG_RECORD_REFS_V4:
            count = reader.u32()
            for _ in range(count):
                record_id = reader.u64()
                generation = reader.u32()
                offset = reader.u64()
                length = reader.u32()
                digest = reader.take(32)
                if length > MAX_RECORD_BYTES:
                    raise ArchiveError("journal record exceeds 1024 bytes")
                self.records[record_id] = ArchivedRecord(
                    record_id=record_id, generation=generation,
                    data=None, offset=offset, length=length,
                    digest=digest,
                )
                if record_id >= self.next_id:
                    self.next_id = record_id + 1
        elif tag == TAG_REPAIR:
            record_id = reader.u64()
            # The bytes themselves are never journaled.  Whether the record
            # is healthy is reconciled against its digest when the data file
            # is hydrated, so a crash between the data write and this entry
            # leaves the record either fully restored or still damaged.
            record = self.records.get(record_id)
            if record is not None and record.digest is not None:
                record.damaged = False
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
        elif tag == TAG_REDACT:
            count = reader.u32()
            for _ in range(count):
                record_id = reader.u64()
                offset = reader.u64()
                length = reader.u32()
                record = self.records.get(record_id)
                if record is not None:
                    record.redacted = True
                    record.data = None
                if length:
                    self._pending_wipes.append((offset, length))
            self._redacted_any = True
        elif tag in (TAG_RESUME, TAG_RESUME_V3):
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
            last_offset = last_digest = last_reply = None
            if reader.u8():
                last_offset = reader.u64()
                if tag == TAG_RESUME:
                    last_digest = hashlib.sha256(
                        reader.take(reader.u32())
                    ).digest()
                else:
                    last_digest = reader.take(reader.u32())
                    if len(last_digest) != 32:
                        raise ArchiveError("invalid journal resume digest")
                last_reply = json.loads(reader.take(reader.u32()).decode("ascii"))
                if not isinstance(last_reply, dict):
                    raise ArchiveError("invalid journal resume reply")
                last_reply = _skeletonize_reply(last_reply)
            self.resume[name] = ResumeState(
                offset=offset,
                active=active,
                pending=pending,
                discard=discard,
                last_offset=last_offset,
                last_digest=last_digest,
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

    def _maybe_compact(self, force: bool = False,
                       allow_data_rewrite: bool = True) -> None:
        """Snapshot-compact the journal, tolerating a half-finished attempt.

        Runs under ``_commit_lock`` only.  When the retained record bytes have
        grown past ``DATA_COMPACT_BYTES`` (dropped/pruned records still occupy
        the append-only data file), the live records are packed into a fresh
        data file and the snapshot is switched to it atomically.  A metadata
        only compaction (``allow_data_rewrite=False``, used by redaction so a
        single request never rewrites the whole byte store) keeps the current
        data file and offsets.
        """
        data_rewrite = (
            allow_data_rewrite and self._data_size > DATA_COMPACT_BYTES
        )
        stale_journal = self._pending_reset_token is not None
        if not force and not data_rewrite and not stale_journal and \
                self._journal_bytes < COMPACT_THRESHOLD:
            return

        with self._state_lock:
            new_token = self.journal_token + 1
            new_offsets = {}
            if data_rewrite:
                new_data_token = max(self._data_token, 0) + 1
                packed = bytearray()
                packed_records: Dict[int, ArchivedRecord] = {}
                for record_id in sorted(self.records):
                    record = self.records[record_id]
                    if record.redacted:
                        new_offsets[record_id] = (len(packed), 0)
                        packed_records[record_id] = ArchivedRecord(
                            record_id=record_id,
                            generation=record.generation,
                            data=None,
                            offset=len(packed),
                            length=0,
                            redacted=True,
                            digest=record.digest,
                        )
                        continue
                    if record.damaged:
                        # Keep the id's slot and its original length; the bad
                        # bytes themselves are copied as a placeholder and
                        # still fail the digest check after the rewrite, so
                        # the record stays damaged rather than being silently
                        # promoted to a healthy-looking entry.
                        body = (record.data
                                if record.data is not None
                                else b"\x00" * record.length)
                        if len(body) != record.length:
                            body = body[:record.length].ljust(record.length,
                                                              b"\x00")
                        new_offsets[record_id] = (len(packed), len(body))
                        packed.extend(body)
                        packed_records[record_id] = ArchivedRecord(
                            record_id=record_id,
                            generation=record.generation,
                            data=bytes(body),
                            offset=new_offsets[record_id][0],
                            length=len(body),
                            digest=record.digest,
                            damaged=True,
                        )
                        continue
                    body = record.data if record.data is not None else b""
                    new_offsets[record_id] = (len(packed), len(body))
                    packed.extend(body)
                    packed_records[record_id] = ArchivedRecord(
                        record_id=record_id,
                        generation=record.generation,
                        data=body,
                        offset=new_offsets[record_id][0],
                        length=len(body),
                        digest=record.digest,
                    )
                state_data = serialize_state(
                    new_token,
                    self.next_id,
                    self.profile,
                    packed_records,
                    self.pages,
                    self.resume,
                    data_token=new_data_token,
                    redacted_any=self._redacted_any,
                )
            else:
                new_data_token = self._data_token
                state_data = serialize_state(
                    new_token,
                    self.next_id,
                    self.profile,
                    self.records,
                    self.pages,
                    self.resume,
                    data_token=self._data_token,
                    redacted_any=self._redacted_any,
                )

        if data_rewrite:
            self._write_data_file(new_data_token, bytes(packed))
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
            if data_rewrite:
                try:
                    os.unlink(self._data_path(new_data_token))
                except OSError:
                    pass
            raise

        # The snapshot now claims the new tokens.  Reset the journal to match;
        # if that fails the pending reset is retried by the next write, and a
        # crash here is healed on startup via the snapshot/journal tokens.
        try:
            self._write_new_journal(new_token)
        except OSError:
            self._pending_reset_token = new_token
            with self._state_lock:
                if data_rewrite:
                    self._switch_data_token_locked(new_data_token, packed)
                    self._pending_wipes = []
            return
        with self._state_lock:
            self.journal_token = new_token
            self._journal_bytes = len(self._journal_header(new_token))
            self._pending_reset_token = None
            if data_rewrite:
                self._switch_data_token_locked(new_data_token, packed)
                self.records.update(packed_records)
                # The fresh data file carries only live content; ranges queued
                # against the old file are meaningless and must not zero bytes
                # at those offsets in the new file.
                self._pending_wipes = []
        if data_rewrite:
            self._remove_stale_data_files()

    def _switch_data_token_locked(self, new_token: int,
                                  packed: bytes) -> None:
        old_token = self._data_token
        self._data_token = new_token
        self._live_data = bytearray(packed)
        self._data_size = len(self._live_data)
        if old_token and old_token != new_token:
            try:
                os.unlink(self._data_path(old_token))
            except OSError:
                pass

    def _write_data_file(self, token: int, payload: bytes) -> None:
        path = self._data_path(token)
        temp = path + ".tmp"
        fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        try:
            view = memoryview(payload)
            written = 0
            while written < len(view):
                chunk = os.write(fd, view[written:])
                if not chunk:
                    raise OSError(errno.EIO, "short data write")
                written += chunk
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(temp, path)
        self._fsync_directory()

    def _zero_ranges(self, ranges: List[Tuple[int, int]]) -> None:
        """Overwrite byte ranges of the live data file with zeros, durably."""
        if not ranges:
            return
        path = self._data_path(self._data_token)
        fd = os.open(path, os.O_WRONLY)
        try:
            for offset, length in ranges:
                position = 0
                zeros = b"\x00" * min(length, 4096)
                while position < length:
                    chunk = min(len(zeros), length - position)
                    os.pwrite(fd, zeros[:chunk], offset + position)
                    position += chunk
            os.fsync(fd)
        finally:
            os.close(fd)
        # Drop the in-memory copies too; the file is now authoritative.
        with self._state_lock:
            for offset, length in ranges:
                end = min(offset + length, len(self._live_data))
                for index in range(offset, end):
                    self._live_data[index] = 0

    def _overwrite_ranges(
        self, ranges: List[Tuple[int, bytes]]
    ) -> None:
        """Overwrite in-place byte ranges of the live data file, durably.

        Used by record repair: the restored bytes have exactly the original
        length and land at the record's existing offset, so no layout, token
        or length changes.  A short write raises ``OSError`` and leaves the
        caller's transaction uncommitted.
        """
        if not ranges:
            return
        path = self._data_path(self._data_token)
        fd = os.open(path, os.O_WRONLY)
        try:
            for offset, payload in ranges:
                view = memoryview(payload)
                written = 0
                while written < len(view):
                    chunk = os.pwrite(fd, view[written:], offset + written)
                    if not chunk:
                        raise OSError(errno.EIO, "short data write")
                    written += chunk
            os.fsync(fd)
        finally:
            os.close(fd)
        with self._state_lock:
            for offset, payload in ranges:
                end = offset + len(payload)
                if end <= len(self._live_data):
                    self._live_data[offset:end] = payload

    def _transaction(self, build, allow_data_rewrite: bool = True):
        """Serialize a durable writer transaction.

        ``build`` runs under ``_state_lock`` against the committed view and
        returns ``(data_bytes, entries, apply_callable, result, wipe,
        overwrite)``.  ``wipe`` is an optional list of data-file byte ranges
        to zero after the journal entry is durable but before any compaction
        can pack the (about-to-be-redacted) bytes elsewhere.  ``overwrite``
        is an optional list of ``(offset, bytes)`` in-place rewrites used by
        record repair; it is applied and fsynced before the journal entry so
        a forced kill can only leave the record fully restored or still
        damaged, never half-fixed.  Any new record ``data_bytes`` are appended
        to the data file and fsynced before the journal is appended.  When
        ``entries`` is not ``None`` the durable journal append runs; the
        in-memory state advances only after every durable write succeeds.  A
        failure rolls the data file back to its pre-request length and leaves
        the store exactly at its pre-request state.
        """
        with self._commit_lock:
            with self._state_lock:
                data_bytes, entries, apply_change, result, wipe, overwrite = \
                    build()
                base_size = self._data_size
            if data_bytes:
                self._append_data(data_bytes, base_size)
            if overwrite:
                # In-place repair bytes must be on disk before the journal
                # entry names the record healthy.  A failure here changes
                # nothing durable: the journal was not touched and the record
                # remains damaged.
                self._overwrite_ranges(overwrite)
            if entries is not None:
                try:
                    self._append_payload(b"".join(entries), self.fault)
                except BaseException:
                    if data_bytes:
                        self._truncate_data(base_size)
                    raise
            with self._state_lock:
                apply_change()
            if wipe:
                # Physical wipe runs while still holding ``_commit_lock`` so a
                # concurrent compaction cannot repack the bytes first.
                try:
                    self._zero_ranges(wipe)
                except OSError:
                    # The journal entry is durable; recovery completes the
                    # wipe from the ranges recorded there.
                    self._pending_wipes.extend(wipe)
            if entries is not None:
                # Post-commit disk maintenance never fails an already-durable
                # request.  A no-op transaction (entries is None) writes
                # nothing and must not trigger a compaction.
                self._maintain_journal(allow_data_rewrite=allow_data_rewrite)
            return result

    def _append_data(self, data_bytes: bytes, base_size: int) -> None:
        if self._data_token == 0:
            raise ArchiveError("no live data file")
        path = self._data_path(self._data_token)
        fd = os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
        try:
            view = memoryview(data_bytes)
            written = 0
            while written < len(view):
                chunk = os.write(fd, view[written:])
                if not chunk:
                    raise OSError(errno.EIO, "short data write")
                written += chunk
            os.fsync(fd)
        finally:
            os.close(fd)

    def _truncate_data(self, size: int) -> None:
        try:
            fd = os.open(self._data_path(self._data_token), os.O_WRONLY)
        except OSError:
            return
        try:
            os.ftruncate(fd, size)
            os.fsync(fd)
        except OSError:
            pass
        finally:
            os.close(fd)

    def _maintain_journal(self, allow_data_rewrite: bool = True) -> None:
        if self._pending_reset_token is not None:
            try:
                # Probe whether journal replacement works again.  If it does,
                # compact from the live state (capturing every append made
                # since the stalled snapshot) instead of using its stale
                # token; if the disk is still full, leave everything in place.
                self._maybe_compact(force=True,
                                    allow_data_rewrite=allow_data_rewrite)
            except OSError:
                return
        else:
            try:
                self._maybe_compact(allow_data_rewrite=allow_data_rewrite)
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
        # A device's most recent successful reply stays replayable field for
        # field (and its ids stay redactable) even after the ids leave the
        # window, so keep those records until the reply is superseded.
        for state in self.resume.values():
            reply = state.last_reply
            if isinstance(reply, dict):
                ids = reply.get("archive_ids")
                if isinstance(ids, list):
                    keep.update(
                        rid for rid in ids if type(rid) is int
                    )
        for record_id in list(self.records):
            if record_id not in keep:
                del self.records[record_id]

    def commit_profile(self, profile: Tuple[int, int]) -> None:
        if profile[1] not in VALID_DELIMITERS:
            raise ArchiveError("invalid delimiter")

        def build():
            if profile == self.profile:
                return b"", None, (lambda: None), None, None, None
            entry = _profile_entry(profile)

            def apply_change():
                self.profile = profile

            return b"", [entry], apply_change, None, None, None

        self._transaction(build)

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
            packing = bytearray()
            base_offset = self._data_size
            for index, (generation, record_data) in enumerate(decoded):
                record_id = base_next_id + index
                archived = ArchivedRecord(
                    record_id=record_id,
                    generation=generation,
                    data=record_data,
                    offset=base_offset + len(packing),
                    length=len(record_data),
                    digest=hashlib.sha256(record_data).digest(),
                )
                packing.extend(record_data)
                new_records.append(archived)
                archive_ids.append(record_id)

            committed = dict(result)
            committed["archive_ids"] = archive_ids

            if not new_records:
                return b"", None, (lambda: None), committed, None, None

            def apply_change():
                self.next_id = base_next_id + len(new_records)
                self.records.update(
                    {archived.record_id: archived for archived in new_records}
                )
                self._live_data.extend(packing)
                self._data_size += len(packing)
                self._prune_locked()

            return (bytes(packing), [_record_refs_v4_entry(new_records)],
                    apply_change, committed, None, None)

        return self._transaction(build)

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
            packing = bytearray()
            base_offset = self._data_size
            new_records = []
            for record_id, (generation, record_data) in zip(
                archive_ids, decoded
            ):
                new_records.append(ArchivedRecord(
                    record_id=record_id,
                    generation=generation,
                    data=record_data,
                    offset=base_offset + len(packing),
                    length=len(record_data),
                    digest=hashlib.sha256(record_data).digest(),
                ))
                packing.extend(record_data)
            reply = reply_factory(archive_ids)
            # Persist a content-free skeleton: successful record items are
            # represented by ``None`` (their bytes live only in the data file
            # and are reconstructed on replay), so no redactable content is
            # ever stored twice.  Error items carry no record bytes.
            skeleton = {
                "records": [
                    dict(item) if isinstance(item, dict) and "error" in item
                    else None
                    for item in reply.get("records", [])
                ],
                "archive_ids": list(archive_ids),
                "next_offset": reply.get("next_offset"),
            }
            state = ResumeState(
                offset=next_offset,
                active=active,
                pending=pending,
                discard=discard,
                last_offset=last_offset,
                # Retain only a digest: the raw request bytes may carry record
                # content that a later redaction must not leave recoverable.
                last_digest=hashlib.sha256(last_data).digest(),
                last_reply=skeleton,
            )

            def apply_change():
                if new_records:
                    self.next_id = base_next_id + len(new_records)
                    self.records.update(
                        {arch.record_id: arch for arch in new_records}
                    )
                    self._live_data.extend(packing)
                    self._data_size += len(packing)
                self.resume[name] = state
                self._prune_locked()

            entries: List[bytes] = []
            if new_records:
                entries.append(_record_refs_v4_entry(new_records))
            entries.append(_resume_entry(name, state))
            return bytes(packing), entries, apply_change, reply, None, None

        return self._transaction(build)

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
        if record.redacted:
            return {
                "id": record.record_id,
                "generation": record.generation,
                "record": None,
                "redacted": True,
            }
        if record.damaged:
            # Never hand unverified bytes out as the original record.
            return {
                "id": record.record_id,
                "generation": record.generation,
                "record": None,
                "damaged": True,
            }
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

            return b"", [_page_entry(page)], apply_change, None, None, None

        self._transaction(build)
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

            return b"", [_ack_entry(reader)], apply_change, None, None, None

        self._transaction(build)
        return {"acked": True}

    # ------------------------------------------------------------------ #
    # Redaction
    # ------------------------------------------------------------------ #

    @staticmethod
    def _validate_redact_ids(ids: object) -> List[int]:
        if not isinstance(ids, list) or not 1 <= len(ids) <= MAX_REDACT_IDS:
            raise ArchiveError(
                "ids must be a list of 1 to 32 distinct positive integers"
            )
        seen = set()
        for record_id in ids:
            if type(record_id) is not int or isinstance(record_id, bool) \
                    or record_id < 1:
                raise ArchiveError(
                    "ids must be a list of 1 to 32 distinct positive integers"
                )
            if record_id in seen:
                raise ArchiveError(
                    "ids must be a list of 1 to 32 distinct positive integers"
                )
            seen.add(record_id)
        return list(ids)

    def _record_in_scope_locked(self, record_id: int) -> bool:
        """True if ``record_id`` is currently addressable for redaction.

        That means it lies in the current 512-record window, in one of the
        outstanding reader pages, or in a fixed device's last successful
        reply (whose ids may already have slid out of the window).
        """
        window_first = self._window_first_locked()
        if window_first <= record_id < self.next_id:
            return True
        for page in self.pages.values():
            if record_id in page.record_ids:
                return True
        for state in self.resume.values():
            reply = state.last_reply
            if isinstance(reply, dict):
                ids = reply.get("archive_ids")
                if isinstance(ids, list) and record_id in ids:
                    return True
        return False

    def redact(self, ids: object) -> Dict[str, object]:
        """Permanently discard the content of the named records.

        The ids, generations, positions and ordering are retained; only the
        record bytes are removed.  The metadata change is journaled and
        fsynced before any reply, then the retained bytes are physically
        zeroed in the data file.  A failed or crashed request leaves the whole
        batch unapplied, or — if its journal entry committed — completes the
        wipe on recovery.  A redaction never rewrites the whole record store,
        so its own disk footprint stays proportional to the batch.
        """
        try:
            requested = self._validate_redact_ids(ids)
        except ArchiveError as error:
            return {"error": str(error)}

        def build():
            for record_id in requested:
                if not self._record_in_scope_locked(record_id):
                    return b"", None, (lambda: None), False, None, None
            ranges = {
                record_id: (
                    self.records[record_id].offset,
                    self.records[record_id].length,
                )
                for record_id in requested
                if record_id in self.records
                and self.records[record_id].length
            }
            to_wipe = list(ranges.values())

            def apply_change():
                for record_id in requested:
                    record = self.records.get(record_id)
                    if record is not None:
                        record.redacted = True
                        record.data = None
                        record.damaged = False
                self._redacted_any = True

            return (b"", [_redact_entry(requested, ranges)],
                    apply_change, True, to_wipe, None)

        applied = self._transaction(build, allow_data_rewrite=False)
        if not applied:
            return {"error": "unknown record"}
        return {"redacted": requested}

    def repair_record(self, record_id: object,
                      record_hex: object) -> Dict[str, object]:
        """Restore one damaged record from the operator's retained bytes.

        The id keeps its archive slot, generation and ordering; only the
        record content is written back to its existing data-file range.  The
        supplied bytes must match the digest of the content originally
        confirmed under that id.  Repeating the same repair is harmless and
        succeeds again.  A redacted id can never be repaired, and an id that
        has lost every reference is reported as unknown.
        """
        if type(record_id) is not int or isinstance(record_id, bool) \
                or record_id < 1:
            return {"error": "id must be a positive integer"}
        if not isinstance(record_hex, str):
            return {"error": "record must be a hexadecimal string"}
        try:
            payload = bytes.fromhex(record_hex)
        except ValueError:
            return {"error": "record must be a hexadecimal string"}
        if len(payload) > MAX_RECORD_BYTES:
            return {"error": f"record exceeds {MAX_RECORD_BYTES} bytes"}

        def build():
            record = self.records.get(record_id)
            if record is None or not self._record_in_scope_locked(record_id):
                return (b"", None, (lambda: None),
                        {"error": "unknown record"}, None, None)
            if record.redacted:
                return (b"", None, (lambda: None),
                        {"error": "redacted record"}, None, None)

            if record.digest is not None:
                matches = (
                    hashlib.sha256(payload).digest() == record.digest
                    and len(payload) == record.length
                )
            else:
                # A pre-v4 record without a persisted digest: compare against
                # the retained bytes directly.  Such a record cannot be
                # detected as damaged anyway.
                matches = (
                    not record.damaged
                    and record.data is not None
                    and payload == record.data
                )
            if not matches:
                return (b"", None, (lambda: None),
                        {"error": "record mismatch"}, None, None)

            if not record.damaged:
                # Idempotent re-submission of the confirmed original.
                return (b"", None, (lambda: None),
                        {"repaired": record_id}, None, None)

            target_offset = record.offset
            target_length = record.length
            if target_offset < 0 or len(payload) != target_length:
                return (b"", None, (lambda: None),
                        {"error": "record mismatch"}, None, None)
            restored = ArchivedRecord(
                record_id=record.record_id,
                generation=record.generation,
                data=bytes(payload),
                offset=target_offset,
                length=target_length,
                digest=record.digest,
                damaged=False,
            )

            def apply_change():
                self.records[record_id] = restored
                self._live_data[target_offset:target_offset + target_length] \
                    = bytes(payload)

            return (b"", [_repair_entry(record_id)], apply_change,
                    {"repaired": record_id}, None,
                    [(target_offset, bytes(payload))])

        return self._transaction(build, allow_data_rewrite=False)

    def materialize_resume_reply(self, reply: dict) -> dict:
        """Rebuild a device's remembered reply from the retained records.

        The persisted skeleton stores only ids/next offset and any error
        items; successful record bytes are read back from the data file here.
        A record whose content was redacted comes back as ``record=null``
        with a ``redacted`` flag, while ids and ``next_offset`` are unchanged.
        """
        with self._state_lock:
            records = reply.get("records")
            ids = reply.get("archive_ids")
            if not isinstance(records, list) or not isinstance(ids, list):
                return dict(reply)
            rebuilt = []
            position = 0
            for item in records:
                if item is None:
                    if position >= len(ids):
                        break
                    record_id = ids[position]
                    position += 1
                    record = self.records.get(record_id)
                    if record is None or record.redacted:
                        generation = record.generation if record else None
                        rebuilt.append({"generation": generation,
                                        "record": None,
                                        "redacted": True})
                    elif record.damaged:
                        rebuilt.append({"generation": record.generation,
                                        "record": None,
                                        "damaged": True})
                    else:
                        rebuilt.append({"generation": record.generation,
                                        "record": record.data.hex()})
                else:
                    rebuilt.append(item)
            result = {"records": rebuilt}
            result["archive_ids"] = list(ids)
            if "next_offset" in reply:
                result["next_offset"] = reply["next_offset"]
            return result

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
