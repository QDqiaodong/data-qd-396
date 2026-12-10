"""Recoverable rolling archive for the optional archive mode.

The store keeps the current 512-record read window plus the complete record
sets pinned by each reader's single outstanding page.  All mutations are
serialized by one process-local lock and every committed state is written to a
temp file, fsynced and atomically renamed.  A request's complete batch is part
of one serialized state update, so a forced exit can leave either the whole
batch or none of it visible after recovery.
"""

from __future__ import annotations

import fcntl
import os
import secrets
import struct
import threading
import zlib
from dataclasses import dataclass
from typing import Dict, List, Tuple

WINDOW_SIZE = 512
MAX_PAGE_COUNT = 256
READERS = ("a", "b")
VALID_DELIMITERS = (0, 10, 30)
MAX_RECORD_BYTES = 1024

STATE_FILENAME = "archive.state"
TEMP_FILENAME = "archive.state.tmp"
LOCK_FILENAME = "archive.lock"

MAGIC = b"ARCV0001"
FORMAT_VERSION = 1


class ArchiveError(RuntimeError):
    """Raised when archive input or persisted state is invalid."""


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


def serialize_state(
    next_id: int,
    profile: Tuple[int, int],
    records: Dict[int, ArchivedRecord],
    pages: Dict[str, ReaderPage],
) -> bytes:
    writer = _ByteWriter()
    writer.buffer.extend(MAGIC)
    writer.u16(FORMAT_VERSION)
    writer.u64(next_id)
    writer.u32(profile[0])
    writer.u8(profile[1])

    writer.u32(len(records))
    for record_id in sorted(records):
        record = records[record_id]
        writer.u64(record.record_id)
        writer.u32(record.generation)
        writer.blob(record.data)

    # The format has one slot for each fixed reader.  An absent slot is a
    # single zero byte; a present slot starts with one and includes its reader.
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

    payload = writer.bytes()
    checksum = zlib.crc32(payload) & 0xFFFFFFFF
    return payload + struct.pack(">I", checksum)


def deserialize_state(
    data: bytes,
) -> Tuple[int, Tuple[int, int], Dict[int, ArchivedRecord], Dict[str, ReaderPage]]:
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
    if version != FORMAT_VERSION:
        raise ArchiveError(f"unsupported archive state version {version}")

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

    if reader.position != len(payload):
        raise ArchiveError("trailing bytes in archive state")

    # Cross-check the small invariants that can be checked without replaying
    # the complete ID stream.
    for page in pages.values():
        if page.reader not in READERS or not page.token:
            raise ArchiveError("invalid persisted page")
        if not 1 <= page.count <= MAX_PAGE_COUNT:
            raise ArchiveError("invalid persisted page count")
        if not page.record_ids or len(page.record_ids) > page.count:
            raise ArchiveError("invalid persisted page ids")
        if page.record_ids != list(range(page.start, page.start + len(page.record_ids))):
            raise ArchiveError("non-contiguous persisted page")
        for record_id in page.record_ids:
            if record_id not in records:
                raise ArchiveError("persisted page references missing record")

    return next_id, (generation, delimiter), records, pages


class ArchiveStore:
    """Thread-safe durable archive and per-reader page coordinator."""

    def __init__(self, directory: str):
        self.directory = os.path.abspath(directory)
        os.makedirs(self.directory, exist_ok=True)

        self.state_path = os.path.join(self.directory, STATE_FILENAME)
        self.temp_path = os.path.join(self.directory, TEMP_FILENAME)
        self.lock_path = os.path.join(self.directory, LOCK_FILENAME)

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
            raise ArchiveError(f"archive directory is already in use: {self.directory}") from error

        self._lock = threading.RLock()
        self._remove_temp_file()

        if os.path.exists(self.state_path):
            with open(self.state_path, "rb") as state_file:
                state_data = state_file.read()
            (
                self.next_id,
                self.profile,
                self.records,
                self.pages,
            ) = deserialize_state(state_data)
        else:
            self.next_id = 1
            self.profile = (0, 10)
            self.records: Dict[int, ArchivedRecord] = {}
            self.pages: Dict[str, ReaderPage] = {}

    @property
    def profile_snapshot(self) -> Tuple[int, int]:
        with self._lock:
            return self.profile

    def worker_initial_snapshot(self) -> Dict[str, object]:
        generation, delimiter = self.profile_snapshot
        return {"profile": [generation, delimiter], "sessions": {}}

    def close(self) -> None:
        with self._lock:
            try:
                fcntl.flock(self._file_lock, fcntl.LOCK_UN)
            except OSError:
                pass
            try:
                os.close(self._file_lock)
            except OSError:
                pass

    def _remove_temp_file(self) -> None:
        try:
            os.unlink(self.temp_path)
        except FileNotFoundError:
            pass
        except OSError:
            # A stale temp file is harmless; the atomic state remains the
            # committed source.  Do not fail startup because of cleanup.
            pass

    def _persist_locked(self) -> None:
        state_data = serialize_state(
            self.next_id, self.profile, self.records, self.pages
        )
        fd = os.open(
            self.temp_path,
            os.O_WRONLY | os.O_CREAT | os.O_TRUNC,
            0o600,
        )
        try:
            with os.fdopen(fd, "wb", closefd=True) as temp_file:
                temp_file.write(state_data)
                temp_file.flush()
                os.fsync(temp_file.fileno())
            os.replace(self.temp_path, self.state_path)

            directory_fd = os.open(self.directory, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
        except BaseException:
            try:
                os.unlink(self.temp_path)
            except FileNotFoundError:
                pass
            raise

    def window_first_id(self) -> int:
        with self._lock:
            return self._window_first_locked()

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

    def commit_device_result(self, result: object) -> object:
        """Commit a worker result and attach archive_ids to feed results."""
        if not isinstance(result, dict):
            return result

        with self._lock:
            # Successful reload results are exactly {generation, delimiter}.
            if (
                "error" not in result
                and "records" not in result
                and type(result.get("generation")) is int
                and type(result.get("delimiter")) is int
                and result["delimiter"] in VALID_DELIMITERS
            ):
                profile = (result["generation"], result["delimiter"])
                if profile != self.profile:
                    self.profile = profile
                    self._persist_locked()
                return result

            records = result.get("records")
            if not isinstance(records, list):
                return result

            archive_ids: List[int] = []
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
                    raise ArchiveError("worker produced non-hex record bytes") from error

                record_id = self.next_id
                self.next_id += 1
                self.records[record_id] = ArchivedRecord(
                    record_id=record_id,
                    generation=generation,
                    data=record_data,
                )
                archive_ids.append(record_id)

            result["archive_ids"] = archive_ids
            if archive_ids:
                self._prune_locked()
                self._persist_locked()
            return result

    @staticmethod
    def validate_read_arguments(reader: object, start: object, count: object) -> None:
        if reader not in READERS:
            raise ArchiveError("reader must be 'a' or 'b'")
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

    def read_page(self, reader: object, start: object, count: object) -> Dict[str, object]:
        self.validate_read_arguments(reader, start, count)
        assert isinstance(reader, str)
        assert isinstance(start, int)
        assert isinstance(count, int)

        with self._lock:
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
            self.pages[reader] = page
            self._prune_locked()
            self._persist_locked()
            return self._page_response_locked(page)

    def ack_page(self, reader: object, page_token: object) -> Dict[str, object]:
        if reader not in READERS or not isinstance(page_token, str) or not page_token:
            return {"error": "unknown page"}

        with self._lock:
            current_page = self.pages.get(reader)
            if (
                current_page is None
                or not secrets.compare_digest(current_page.token, page_token)
            ):
                # Deliberately do not look up the token in the other reader's
                # page: an other-reader token must not release anything.
                return {"error": "unknown page"}

            del self.pages[reader]
            self._prune_locked()
            self._persist_locked()
            return {"acked": True}
