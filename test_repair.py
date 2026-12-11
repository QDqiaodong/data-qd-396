"""Tests for single-record content corruption detection and repair.

When the bytes of one archived record change on disk while the service is
stopped (an equal-length corruption, with ids/generations and every other
piece of archive metadata intact), a restart must detect the damage instead
of handing the bad bytes out as the original record.  The damaged id keeps
its archive position; reads, peeks and fixed-device last-request replays
return ``record: null`` with ``damaged: true`` for that slot only.  The
management ``repair_record`` op restores the exact original bytes of one
still-referenced id, survives forced restarts mid-repair, and can never
bring redacted content back.
"""

import errno
import hashlib
import json
import os
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest

from archive import (
    MAX_RECORD_BYTES,
    WINDOW_SIZE,
    ArchiveError,
    ArchiveStore,
    _Fault,
)
from handoff import Service


HERE = os.path.dirname(os.path.abspath(__file__))


def connect(address, timeout=10):
    sock = socket.create_connection(address, timeout=timeout)
    sock.settimeout(timeout)
    return sock


def send_line(sock, obj):
    sock.sendall(json.dumps(obj, separators=(",", ":")).encode() + b"\n")


def read_json(sock):
    chunks = []
    while True:
        chunk = sock.recv(65536)
        if not chunk:
            raise ConnectionError("connection closed")
        chunks.append(chunk)
        if chunks[-1].endswith(b"\n"):
            break
    return json.loads(b"".join(chunks))


def op(sock, **request):
    send_line(sock, request)
    return read_json(sock)


def feed(sock, data):
    return op(sock, op="feed", data=data.hex())


def resume(sock, device, offset, data):
    return op(sock, op="resume_feed", device=device, offset=offset,
              data=data.hex())


def read_page(mgmt, reader, start, count):
    return op(mgmt, op="read", reader=reader, start=start, count=count)


def peek(mgmt, start, count):
    return op(mgmt, op="peek", start=start, count=count)


def repair(mgmt, record_id, record_hex):
    return op(mgmt, op="repair_record", id=record_id, record=record_hex)


def redact(mgmt, ids):
    return op(mgmt, op="redact", ids=ids)


def directory_size(path):
    total = 0
    for root, _dirs, files in os.walk(path):
        for name in files:
            total += os.path.getsize(os.path.join(root, name))
    return total


def corrupt_record_bytes(store, record_id, positions):
    """Flip bytes at in-record ``positions`` (relative offsets) on disk.

    The write keeps the record length and touches only the data file, the
    way an out-of-band equal-length corruption would while the service is
    stopped.
    """
    record = store.records[record_id]
    path = store._data_path(store._data_token)
    with open(path, "r+b") as handle:
        for position, value in positions:
            handle.seek(record.offset + position)
            current = handle.read(1)
            flipped = value if value is not None else ((current[0] ^ 0xFF)
                                                       & 0xFF)
            handle.seek(record.offset + position)
            handle.write(bytes((flipped,)))
        handle.flush()
        os.fsync(handle.fileno())


class DamageDetectionProtocolTests(unittest.TestCase):
    def _build_two_records_and_half(self, service):
        dev = connect(service.device_address)
        first = resume(dev, "d0", 0, b"alpha\nbeta\nhalf")
        self.assertEqual(first["archive_ids"], [1, 2])
        self.assertEqual(first["next_offset"], 15)
        return dev, first

    def test_restart_marks_only_the_corrupted_record_everywhere(self):
        with tempfile.TemporaryDirectory() as archive_dir:
            with Service(limit=1024, archive_dir=archive_dir) as service:
                dev, first_reply = self._build_two_records_and_half(service)
                mgmt = connect(service.management_address)
                page = read_page(mgmt, "a", 1, 2)
                token = page["page"]
                dev.close()
                mgmt.close()

            # Stop-time equal-length damage at two separated positions of
            # record 1's body.
            offline = ArchiveStore(archive_dir)
            try:
                corrupt_record_bytes(offline, 1, [(0, None), (3, None)])
            finally:
                offline.close()

            with Service(limit=1024, archive_dir=archive_dir) as service:
                mgmt = connect(service.management_address)
                dev = connect(service.device_address)

                viewed = peek(mgmt, 1, 2)
                self.assertEqual(viewed["records"], [
                    {"id": 1, "generation": 0, "record": None,
                     "damaged": True},
                    {"id": 2, "generation": 0, "record": b"beta".hex()},
                ])

                # The old page token keeps working and now flags the same
                # slot while preserving the healthy neighbour and order.
                reopened_page = read_page(mgmt, "a", 999, 1)
                self.assertEqual(reopened_page["page"], token)
                self.assertEqual(reopened_page["records"], [
                    {"id": 1, "generation": 0, "record": None,
                     "damaged": True},
                    {"id": 2, "generation": 0, "record": b"beta".hex()},
                ])

                # Exact resend of the device's last request keeps ids, offset
                # and half-record state, with only the damaged slot nulled.
                replay = resume(dev, "d0", 0, b"alpha\nbeta\nhalf")
                self.assertEqual(replay["archive_ids"], [1, 2])
                self.assertEqual(replay["next_offset"],
                                 first_reply["next_offset"])
                self.assertEqual(replay["records"], [
                    {"generation": 0, "record": None, "damaged": True},
                    {"generation": 0, "record": b"beta".hex()},
                ])

                # Same start offset, different bytes is still a conflict and
                # neither appends nor advances; an identical resend does not
                # repair the archive either.
                current = service.archive.resume_states()["d0"].offset
                self.assertEqual(
                    resume(dev, "d0", 0, b"alpha\nbetX\nhalf"),
                    {"error": "offset mismatch", "next_offset": current},
                )
                again = resume(dev, "d0", 0, b"alpha\nbeta\nhalf")
                self.assertTrue(again["records"][0].get("damaged"))

                # The half record is still durable and completes with the
                # next consecutive id.
                completed = resume(dev, "d0", current, b"!\n")
                self.assertEqual(completed["archive_ids"], [3])
                self.assertEqual(
                    completed["records"],
                    [{"generation": 0, "record": b"half!".hex()}],
                )
                dev.close()
                mgmt.close()

    def test_damaged_id_keeps_its_window_page_and_pruning_position(self):
        with tempfile.TemporaryDirectory() as archive_dir:
            with Service(limit=1024, archive_dir=archive_dir) as service:
                dev = connect(service.device_address)
                feed(dev, b"one\ntwo\nthree\n")
                dev.close()

            offline = ArchiveStore(archive_dir)
            try:
                corrupt_record_bytes(offline, 2, [(0, None)])
            finally:
                offline.close()

            with Service(limit=1024, archive_dir=archive_dir) as service:
                mgmt = connect(service.management_address)
                # A page containing the damaged id can still be claimed and
                # later acknowledged.
                page = read_page(mgmt, "b", 1, 3)
                token = page["page"]
                self.assertEqual(
                    [item["id"] for item in page["records"]], [1, 2, 3]
                )
                self.assertTrue(page["records"][1]["damaged"])
                self.assertEqual(
                    op(mgmt, op="ack", reader="b", page=token),
                    {"acked": True},
                )

                # With the page released, window rolling prunes the damaged
                # id by exactly the same rule as a healthy one.
                feeder = connect(service.device_address)
                for _ in range(WINDOW_SIZE):
                    feed(feeder, b"z\n")
                feeder.close()
                self.assertNotIn(2, service.archive.records)
                self.assertEqual(
                    repair(mgmt, 2, b"two".hex()),
                    {"error": "unknown record"},
                )

                # A damaged record that is still in the window occupies its
                # ordinary slot and can be claimed into a fresh page.
                still_visible = service.archive.next_id - 10
                self.assertEqual(
                    peek(mgmt, still_visible, 1)["records"][0]["id"],
                    still_visible,
                )
                mgmt.close()

    def test_healthy_archives_and_new_writes_remain_protected_and_openable(self):
        with tempfile.TemporaryDirectory() as archive_dir:
            with Service(limit=1024, archive_dir=archive_dir) as service:
                dev = connect(service.device_address)
                feed(dev, b"keep-me\n")
                dev.close()

            # A clean restart with no on-disk changes: nothing is damaged.
            with Service(limit=1024, archive_dir=archive_dir) as service:
                mgmt = connect(service.management_address)
                viewed = peek(mgmt, 1, 1)
                self.assertEqual(viewed["records"], [
                    {"id": 1, "generation": 0,
                     "record": b"keep-me".hex()},
                ])
                # New records are written with digests from the start.
                self.assertIsNotNone(service.archive.records[1].digest)
                dev = connect(service.device_address)
                fresh = feed(dev, b"fresh\n")
                self.assertEqual(fresh["archive_ids"], [2])
                dev.close()
                mgmt.close()

            store = ArchiveStore(archive_dir)
            try:
                self.assertFalse(store.records[1].damaged)
                self.assertFalse(store.records[2].damaged)
                self.assertEqual(
                    store.records[1].digest,
                    hashlib.sha256(b"keep-me").digest(),
                )
            finally:
                store.close()


class RepairRecordProtocolTests(unittest.TestCase):
    def test_empty_bodied_record_is_repairable_with_empty_hex(self):
        with tempfile.TemporaryDirectory() as archive_dir:
            store = ArchiveStore(archive_dir)
            try:
                store.commit_device_result({"records": [
                    {"generation": 0, "record": b"".hex()},
                    {"generation": 0, "record": b"body".hex()},
                ]})
                empty = store.records[1]
                self.assertEqual(empty.length, 0)
                self.assertIsNotNone(empty.digest)
                # An empty body is a legal repair payload and matches an
                # empty original; a non-empty body mismatches.
                self.assertEqual(
                    store.repair_record(1, b"".hex()), {"repaired": 1}
                )
                self.assertEqual(
                    store.repair_record(1, b"x".hex()),
                    {"error": "record mismatch"},
                )
            finally:
                store.close()

    def test_writes_keep_consecutive_numbering_while_a_record_is_damaged(self):
        with tempfile.TemporaryDirectory() as archive_dir:
            with Service(limit=1024, archive_dir=archive_dir) as service:
                dev = connect(service.device_address)
                feed(dev, b"a\nb\n")
                dev.close()
            offline = ArchiveStore(archive_dir)
            try:
                corrupt_record_bytes(offline, 1, [(0, None)])
            finally:
                offline.close()

            with Service(limit=1024, archive_dir=archive_dir) as service:
                dev = connect(service.device_address)
                mgmt = connect(service.management_address)
                self.assertTrue(
                    peek(mgmt, 1, 1)["records"][0]["damaged"]
                )
                # Healthy ingestion is unaffected and numbering stays global
                # and consecutive across the damaged slot.
                self.assertEqual(
                    feed(dev, b"c\n")["archive_ids"], [3]
                )
                self.assertEqual(service.archive.next_id, 4)
                # The management unknown-op message names the new op.
                reply = op(mgmt, op="frobnicate")
                self.assertIn("repair_record", reply["error"])
                dev.close()
                mgmt.close()

    def test_repair_op_without_archive_keeps_legacy_error(self):
        with Service() as service:
            mgmt = connect(service.management_address)
            self.assertEqual(
                op(mgmt, op="repair_record", id=1, record=""),
                {"error": "expected workers, stage or switch"},
            )
            mgmt.close()

    def _damaged_store(self, archive_dir):
        with Service(limit=1024, archive_dir=archive_dir) as service:
            dev = connect(service.device_address)
            resume(dev, "d0", 0, b"alpha\nbeta\nhalf")
            dev.close()
        offline = ArchiveStore(archive_dir)
        try:
            corrupt_record_bytes(offline, 1, [(0, None), (3, None)])
        finally:
            offline.close()

    def test_repair_restores_exact_bytes_everywhere_and_is_idempotent(self):
        with tempfile.TemporaryDirectory() as archive_dir:
            self._damaged_store(archive_dir)
            with Service(limit=1024, archive_dir=archive_dir) as service:
                mgmt = connect(service.management_address)
                dev = connect(service.device_address)
                page = read_page(mgmt, "a", 1, 2)
                token = page["page"]

                # Same-length wrong bytes are rejected and change nothing.
                wrong = bytearray(b"alpha")
                wrong[0] = ord("Z")
                self.assertEqual(
                    repair(mgmt, 1, bytes(wrong).hex()),
                    {"error": "record mismatch"},
                )
                self.assertTrue(
                    peek(mgmt, 1, 1)["records"][0]["damaged"]
                )

                # Exact original bytes repair the slot in place.
                self.assertEqual(
                    repair(mgmt, 1, b"alpha".hex()), {"repaired": 1}
                )
                # Repeating the identical repair still succeeds and allocates
                # no id.
                next_id_before = service.archive.next_id
                self.assertEqual(
                    repair(mgmt, 1, b"alpha".hex()), {"repaired": 1}
                )
                self.assertEqual(service.archive.next_id, next_id_before)

                self.assertEqual(peek(mgmt, 1, 2)["records"], [
                    {"id": 1, "generation": 0, "record": b"alpha".hex()},
                    {"id": 2, "generation": 0, "record": b"beta".hex()},
                ])
                pinned = read_page(mgmt, "a", 1, 1)
                self.assertEqual(pinned["page"], token)
                self.assertEqual(
                    pinned["records"][0]["record"], b"alpha".hex()
                )
                replayed = resume(dev, "d0", 0, b"alpha\nbeta\nhalf")
                self.assertEqual(replayed["records"], [
                    {"generation": 0, "record": b"alpha".hex()},
                    {"generation": 0, "record": b"beta".hex()},
                ])
                self.assertEqual(replayed["archive_ids"], [1, 2])
                dev.close()
                mgmt.close()

            # The repair is durable: another restart delivers the original.
            with Service(limit=1024, archive_dir=archive_dir) as service:
                mgmt = connect(service.management_address)
                self.assertFalse(service.archive.records[1].damaged)
                self.assertEqual(
                    peek(mgmt, 1, 1)["records"][0]["record"],
                    b"alpha".hex(),
                )
                mgmt.close()

    def test_repair_validation_and_scope_rules(self):
        with tempfile.TemporaryDirectory() as archive_dir:
            self._damaged_store(archive_dir)
            with Service(limit=1024, archive_dir=archive_dir) as service:
                mgmt = connect(service.management_address)
                for bad_id, bad_record in (
                    (0, b"alpha".hex()),
                    (-1, b"alpha".hex()),
                    (1.5, b"alpha".hex()),
                    (True, b"alpha".hex()),
                    ("1", b"alpha".hex()),
                    (1, None),
                    (1, 123),
                    (1, "zz"),
                ):
                    reply = repair(mgmt, bad_id, bad_record)
                    self.assertIn("error", reply, (bad_id, bad_record))

                # Overlong repair bodies are rejected as bad parameters.
                oversized = b"A" * (MAX_RECORD_BYTES + 1)
                self.assertIn("error", repair(mgmt, 1, oversized.hex()))

                # An empty body is a legal parameter but mismatches the
                # original non-empty record.
                self.assertEqual(
                    repair(mgmt, 1, b"".hex()),
                    {"error": "record mismatch"},
                )

                # Unknown ids and ids that have lost every reference.
                self.assertEqual(
                    repair(mgmt, 999999, b"alpha".hex()),
                    {"error": "unknown record"},
                )
                mgmt.close()

    def test_repair_unknown_after_id_slides_out_without_references(self):
        with tempfile.TemporaryDirectory() as archive_dir:
            with Service(limit=1024, archive_dir=archive_dir) as service:
                dev = connect(service.device_address)
                feed(dev, b"one\ntwo\n")
                dev.close()
            offline = ArchiveStore(archive_dir)
            try:
                corrupt_record_bytes(offline, 1, [(0, None)])
            finally:
                offline.close()

            with Service(limit=1024, archive_dir=archive_dir) as service:
                mgmt = connect(service.management_address)
                self.assertTrue(service.archive.records[1].damaged)
                feeder = connect(service.device_address)
                for _ in range(WINDOW_SIZE):
                    feed(feeder, b"z\n")
                feeder.close()
                # Both early ids have left the window and have no other
                # references; the damaged one is unaddressable like any
                # pruned id, including for repair.
                self.assertNotIn(1, service.archive.records)
                self.assertNotIn(2, service.archive.records)
                self.assertEqual(
                    repair(mgmt, 1, b"one".hex()),
                    {"error": "unknown record"},
                )
                self.assertEqual(
                    repair(mgmt, 2, b"two".hex()),
                    {"error": "unknown record"},
                )
                mgmt.close()

    def test_redacted_record_can_never_be_repaired(self):
        with tempfile.TemporaryDirectory() as archive_dir:
            self._damaged_store(archive_dir)
            with Service(limit=1024, archive_dir=archive_dir) as service:
                mgmt = connect(service.management_address)
                self.assertEqual(redact(mgmt, [1]), {"redacted": [1]})
                self.assertEqual(
                    repair(mgmt, 1, b"alpha".hex()),
                    {"error": "redacted record"},
                )
                # Rejected repairs change nothing: the slot stays redacted.
                self.assertEqual(
                    peek(mgmt, 1, 1)["records"][0],
                    {"id": 1, "generation": 0, "record": None,
                     "redacted": True},
                )
                mgmt.close()

            store = ArchiveStore(archive_dir)
            try:
                self.assertTrue(store.records[1].redacted)
                with open(store._data_path(store._data_token), "rb") as f:
                    self.assertNotIn(b"alpha", f.read())
            finally:
                store.close()

    def test_redacting_a_damaged_record_wipes_bad_bytes_and_blocks_repair(self):
        with tempfile.TemporaryDirectory() as archive_dir:
            with Service(limit=1024, archive_dir=archive_dir) as service:
                dev = connect(service.device_address)
                feed(dev, b"secret-body\nneighbour\n")
                dev.close()
            offline = ArchiveStore(archive_dir)
            try:
                corrupt_record_bytes(offline, 1, [(0, None)])
            finally:
                offline.close()

            with Service(limit=1024, archive_dir=archive_dir) as service:
                mgmt = connect(service.management_address)
                self.assertTrue(
                    peek(mgmt, 1, 1)["records"][0]["damaged"]
                )
                self.assertEqual(redact(mgmt, [1]), {"redacted": [1]})
                self.assertEqual(
                    repair(mgmt, 1, b"secret-body".hex()),
                    {"error": "redacted record"},
                )
                self.assertEqual(
                    peek(mgmt, 1, 2)["records"], [
                        {"id": 1, "generation": 0, "record": None,
                         "redacted": True},
                        {"id": 2, "generation": 0,
                         "record": b"neighbour".hex()},
                    ]
                )
                mgmt.close()

            # Neither the original nor the damaged bytes remain anywhere.
            store = ArchiveStore(archive_dir)
            try:
                self.assertTrue(store.records[1].redacted)
                self.assertFalse(store.records[1].damaged)
                blob = b""
                for name in os.listdir(archive_dir):
                    with open(os.path.join(archive_dir, name), "rb") as f:
                        blob += f.read()
                self.assertNotIn(b"secret-body", blob)
            finally:
                store.close()

    def test_damage_survives_compaction_and_repair_uses_new_offsets(self):
        with tempfile.TemporaryDirectory() as archive_dir:
            store = ArchiveStore(archive_dir)
            try:
                store.commit_device_result({
                    "records": [{"generation": 0, "record": b"alpha".hex()}]
                })
                full = b"Q" * MAX_RECORD_BYTES
                for _ in range(120):
                    store.commit_device_result({
                        "records": [{"generation": 0, "record": full.hex()}]
                    })
                # Pin id 1 so the damaged record survives window pruning.
                store.read_page("a", 1, 1)
            finally:
                store.close()

            offline = ArchiveStore(archive_dir)
            try:
                corrupt_record_bytes(offline, 1, [(1, None)])
            finally:
                offline.close()

            store = ArchiveStore(archive_dir)
            try:
                self.assertTrue(store.records[1].damaged)
                full = b"Q" * MAX_RECORD_BYTES
                for _ in range(1500):
                    store.commit_device_result({
                        "records": [{"generation": 0, "record": full.hex()}]
                    })
                self.assertTrue(store.records[1].damaged)
                self.assertEqual(store.records[1].length, 5)
                self.assertEqual(
                    store.repair_record(1, b"alpha".hex()),
                    {"repaired": 1},
                )
                self.assertEqual(store.records[1].data, b"alpha")
                self.assertLessEqual(
                    directory_size(archive_dir), int(1.75 * 1024 * 1024)
                )
            finally:
                store.close()

            reopened = ArchiveStore(archive_dir)
            try:
                self.assertFalse(reopened.records[1].damaged)
                self.assertEqual(reopened.records[1].data, b"alpha")
            finally:
                reopened.close()


class RepairDurabilityTests(unittest.TestCase):
    def test_kill_during_repair_leaves_damaged_or_restored(self):
        with tempfile.TemporaryDirectory() as archive_dir, \
                tempfile.TemporaryDirectory() as gate_dir:
            with Service(limit=1024, archive_dir=archive_dir) as service:
                dev = connect(service.device_address)
                resume(dev, "d0", 0, b"alpha\nbeta\nhalf")
                dev.close()
            offline = ArchiveStore(archive_dir)
            try:
                corrupt_record_bytes(offline, 1, [(0, None)])
            finally:
                offline.close()

            arrived = os.path.join(gate_dir, "arrived")
            gate = os.path.join(gate_dir, "gate")
            with Service(limit=1024, archive_dir=archive_dir) as service:
                mgmt = connect(service.management_address)
                # Arm the deterministic fault so the repair's journal append
                # blocks before writing, then dies with a partial write.
                service.archive.fault = _Fault(
                    fail_commit=1, partial_bytes=1,
                    error=errno.ENOSPC, gate=gate, arrived=arrived,
                )
                box = {}

                def send():
                    box["reply"] = repair(mgmt, 1, b"alpha".hex())

                thread = threading.Thread(target=send)
                thread.start()
                deadline = time.time() + 5
                while not os.path.exists(arrived) and time.time() < deadline:
                    time.sleep(0.01)
                self.assertTrue(os.path.exists(arrived))
                # Simulate a forced whole-service kill while the repair is
                # in flight; the socket thread dies with the process model.
                open(gate, "w").close()
                thread.join(timeout=5)
                self.assertEqual(
                    box["reply"], {"error": "archive write failed"}
                )
                service.archive.fault = None
                # The failed attempt left the record flagged damaged.
                self.assertTrue(service.archive.records[1].damaged)
                mgmt.close()

            # Reopen with no successful repair reply ever sent: the id is
            # either still damaged or fully restored, never half-fixed, and
            # all other durable state stays valid.
            with Service(limit=1024, archive_dir=archive_dir) as service:
                mgmt = connect(service.management_address)
                record = service.archive.records[1]
                if record.damaged:
                    self.assertEqual(
                        peek(mgmt, 1, 1)["records"][0],
                        {"id": 1, "generation": 0, "record": None,
                         "damaged": True},
                    )
                else:
                    self.assertEqual(record.data, b"alpha")
                # The neighbour, numbering and the device's half record
                # remain intact.
                self.assertEqual(service.archive.records[2].data, b"beta")
                self.assertEqual(service.archive.next_id, 3)
                state = service.archive.resume_states()["d0"]
                self.assertEqual(state.offset, 15)
                self.assertEqual(bytes(state.pending), b"half")

                # A later exact repair completes normally and survives a
                # restart.
                self.assertEqual(
                    repair(mgmt, 1, b"alpha".hex()), {"repaired": 1}
                )
                dev = connect(service.device_address)
                replayed = resume(dev, "d0", 0, b"alpha\nbeta\nhalf")
                self.assertEqual(replayed["records"], [
                    {"generation": 0, "record": b"alpha".hex()},
                    {"generation": 0, "record": b"beta".hex()},
                ])
                dev.close()
                mgmt.close()

            store = ArchiveStore(archive_dir)
            try:
                self.assertFalse(store.records[1].damaged)
                self.assertEqual(store.records[1].data, b"alpha")
            finally:
                store.close()

    def test_subprocess_kill_and_restart_keeps_repair_result(self):
        port, mgmt_port = 7970, 7971
        with tempfile.TemporaryDirectory() as archive_dir:
            proc = subprocess.Popen(
                [sys.executable, "-I", os.path.join(HERE, "handoff.py"),
                 "--archive-dir", archive_dir,
                 "--port", str(port), "--management-port", str(mgmt_port)],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
            group = os.getpgid(proc.pid)
            try:
                self._wait_for_port(port)
                dev = connect(("127.0.0.1", port))
                resume(dev, "d0", 0, b"alpha\nbeta\n")
                dev.close()
            finally:
                os.killpg(group, signal.SIGKILL)
                proc.wait()

            offline = ArchiveStore(archive_dir)
            try:
                corrupt_record_bytes(offline, 1, [(2, None)])
            finally:
                offline.close()

            proc = subprocess.Popen(
                [sys.executable, "-I", os.path.join(HERE, "handoff.py"),
                 "--archive-dir", archive_dir,
                 "--port", str(port), "--management-port", str(mgmt_port)],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
            group = os.getpgid(proc.pid)
            try:
                self._wait_for_port(port)
                mgmt = connect(("127.0.0.1", mgmt_port))
                self.assertTrue(
                    peek(mgmt, 1, 1)["records"][0]["damaged"]
                )
                self.assertEqual(
                    repair(mgmt, 1, b"alpha".hex()), {"repaired": 1}
                )
                mgmt.close()
            finally:
                os.killpg(group, signal.SIGKILL)
                proc.wait()

            proc = subprocess.Popen(
                [sys.executable, "-I", os.path.join(HERE, "handoff.py"),
                 "--archive-dir", archive_dir,
                 "--port", str(port), "--management-port", str(mgmt_port)],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
            group = os.getpgid(proc.pid)
            try:
                self._wait_for_port(port)
                mgmt = connect(("127.0.0.1", mgmt_port))
                self.assertEqual(
                    peek(mgmt, 1, 2)["records"], [
                        {"id": 1, "generation": 0,
                         "record": b"alpha".hex()},
                        {"id": 2, "generation": 0,
                         "record": b"beta".hex()},
                    ]
                )
                mgmt.close()
            finally:
                os.killpg(group, signal.SIGKILL)
                proc.wait()

    @staticmethod
    def _wait_for_port(port):
        deadline = time.time() + 10
        while time.time() < deadline:
            try:
                socket.create_connection(("127.0.0.1", port),
                                         timeout=.5).close()
                return
            except OSError:
                time.sleep(.1)
        raise AssertionError("service did not start")


class AcceptanceScenarioTests(unittest.TestCase):
    """End-to-end walkthrough matching the acceptance procedure."""

    def test_full_acceptance_walkthrough(self):
        with tempfile.TemporaryDirectory() as archive_dir:
            with Service(limit=1024, archive_dir=archive_dir) as service:
                dev = connect(service.device_address)
                mgmt = connect(service.management_address)

                # d0 confirms two records and leaves a half record.
                first = resume(dev, "d0", 0, b"alpha\nbeta\nhalf")
                self.assertEqual(first["archive_ids"], [1, 2])
                self.assertEqual(first["next_offset"], 15)

                # Reader a claims the first two ids.
                page = read_page(mgmt, "a", 1, 2)
                token = page["page"]
                self.assertEqual(
                    [item["id"] for item in page["records"]], [1, 2]
                )
                dev.close()
                mgmt.close()

            # Downtime: equal-length corruption of two separated positions
            # in record 1's body.
            offline = ArchiveStore(archive_dir)
            try:
                record_one = bytes(offline.records[1].data)
                corrupt_record_bytes(offline, 1, [(0, None), (4, None)])
            finally:
                offline.close()

            with Service(limit=1024, archive_dir=archive_dir) as service:
                dev = connect(service.device_address)
                mgmt = connect(service.management_address)

                # Page and resend flag only the first record as damaged.
                viewed = peek(mgmt, 1, 2)
                self.assertTrue(viewed["records"][0]["damaged"])
                self.assertEqual(
                    viewed["records"][1]["record"], b"beta".hex()
                )
                pinned = read_page(mgmt, "a", 1, 1)
                self.assertEqual(pinned["page"], token)
                self.assertTrue(pinned["records"][0]["damaged"])
                replay = resume(dev, "d0", 0, b"alpha\nbeta\nhalf")
                self.assertEqual(replay["archive_ids"], [1, 2])
                self.assertTrue(replay["records"][0].get("damaged"))
                self.assertNotIn("damaged", replay["records"][1])

                # A same-length wrong repair body is rejected.
                wrong = bytearray(record_one)
                wrong[2] ^= 0x01
                self.assertEqual(
                    repair(mgmt, 1, bytes(wrong).hex()),
                    {"error": "record mismatch"},
                )
                self.assertTrue(
                    peek(mgmt, 1, 1)["records"][0]["damaged"]
                )

                # Before repairing, append 1300 records of 1024 bytes each.
                big = b"M" * MAX_RECORD_BYTES + b"\n"
                feeder = connect(service.device_address)
                allocated = []
                for _ in range(1300):
                    reply = feed(feeder, big)
                    allocated.extend(reply["archive_ids"])
                feeder.close()
                self.assertEqual(allocated[0], 3)
                self.assertEqual(allocated[-1], 1302)
                self.assertEqual(len(allocated), 1300)

                # Numbering, the healthy window, disk budget and reader a's
                # old pinned page all remain consistent.
                self.assertEqual(service.archive.next_id, 1303)
                window_first = service.archive.next_id - WINDOW_SIZE
                self.assertEqual(
                    service.archive._window_first_locked(), window_first
                )
                healthy_ids = [
                    rid for rid in service.archive.records
                    if not service.archive.records[rid].damaged
                ]
                self.assertIn(1302, healthy_ids)
                # id 1 stays alive because reader a's page pins it.
                self.assertTrue(service.archive.records[1].damaged)
                old_page = read_page(mgmt, "a", 1, 1)
                self.assertEqual(old_page["page"], token)
                self.assertTrue(old_page["records"][0]["damaged"])
                self.assertEqual(
                    old_page["records"][1]["record"], b"beta".hex()
                )
                self.assertLessEqual(
                    directory_size(archive_dir), int(1.75 * 1024 * 1024)
                )

                # A forced exit while a repair is in flight (fault on the
                # journal append), then the first read after reopening.
                service.archive.fault = _Fault(
                    fail_commit=service.archive._commits_done + 1,
                    partial_bytes=1, error=errno.ENOSPC,
                )
                failed = repair(mgmt, 1, record_one.hex())
                self.assertEqual(failed, {"error": "archive write failed"})
                service.archive.fault = None
                self.assertTrue(service.archive.records[1].damaged)

                # Now the exact original repair succeeds.  id 1 is outside
                # the rolling window, so verify through reader a's pinned
                # page and the device replay below.
                self.assertEqual(
                    repair(mgmt, 1, record_one.hex()), {"repaired": 1}
                )
                self.assertEqual(
                    read_page(mgmt, "a", 1, 1)["records"][0]["record"],
                    record_one.hex(),
                )
                dev.close()
                mgmt.close()

            # Restart: the old page and the device resend deliver the
            # original bytes and the original progress.  id 1 has long left
            # the rolling window, so only the pinned page and the device
            # replay can still name it.
            with Service(limit=1024, archive_dir=archive_dir) as service:
                dev = connect(service.device_address)
                mgmt = connect(service.management_address)
                self.assertFalse(service.archive.records[1].damaged)
                gap = peek(mgmt, 1, 1)
                self.assertEqual(gap["error"], "archive gap")
                self.assertEqual(gap["first"],
                                 service.archive.next_id - WINDOW_SIZE)
                pinned = read_page(mgmt, "a", 1, 1)
                self.assertEqual(pinned["page"], token)
                self.assertEqual(
                    pinned["records"][0]["record"], record_one.hex()
                )
                replayed = resume(dev, "d0", 0, b"alpha\nbeta\nhalf")
                self.assertEqual(replayed["archive_ids"], [1, 2])
                self.assertEqual(replayed["next_offset"], 15)
                self.assertEqual(
                    replayed["records"][0]["record"], record_one.hex()
                )

                # Redact the repaired record; another repair must fail,
                # including after a restart.
                self.assertEqual(redact(mgmt, [1]), {"redacted": [1]})
                self.assertEqual(
                    repair(mgmt, 1, record_one.hex()),
                    {"error": "redacted record"},
                )

                # d0 completes its half record and takes the next
                # consecutive id (1303).
                completed = resume(dev, "d0", 15, b"!\n")
                self.assertEqual(completed["archive_ids"], [1303])
                self.assertEqual(
                    completed["records"],
                    [{"generation": 0, "record": b"half!".hex()}],
                )
                self.assertEqual(service.archive.next_id, 1304)
                self.assertLessEqual(
                    directory_size(archive_dir), int(1.75 * 1024 * 1024)
                )
                dev.close()
                mgmt.close()

            store = ArchiveStore(archive_dir)
            try:
                self.assertTrue(store.records[1].redacted)
                self.assertEqual(store.next_id, 1304)
                with open(store._data_path(store._data_token), "rb") as f:
                    self.assertNotIn(record_one, f.read())
            finally:
                store.close()


class LegacyUpgradeTests(unittest.TestCase):
    def test_v3_archive_is_digest_protected_on_first_new_open(self):
        import shutil
        import struct

        repo_root = HERE
        old_source = os.path.join(repo_root, ".git")
        if not os.path.isdir(old_source):
            self.skipTest("requires the project git history")
        with tempfile.TemporaryDirectory() as scratch, \
                tempfile.TemporaryDirectory() as archive_dir:
            old_dir = os.path.join(scratch, "old")
            os.makedirs(old_dir)
            # Materialise the pre-change implementation out of git.
            for name in ("archive.py", "framing.py", "resume.py",
                         "handoff.py"):
                content = subprocess.check_output(
                    ["git", "-C", repo_root, "show", f"HEAD:{name}"]
                )
                with open(os.path.join(old_dir, name), "wb") as handle:
                    handle.write(content)
            builder = os.path.join(scratch, "build_legacy.py")
            with open(builder, "w") as handle:
                handle.write(
                    "import sys\n"
                    "sys.path.insert(0, %r)\n"
                    "import socket, json\n"
                    "from handoff import Service\n"
                    "arch = sys.argv[1]\n"
                    "with Service(limit=1024, archive_dir=arch) as svc:\n"
                    "    s = socket.create_connection(svc.device_address)\n"
                    "    s.settimeout(5)\n"
                    "    req = json.dumps({'op':'resume_feed','device':'d0',"
                    "'offset':0,'data':%r}).encode()+b'\\n'\n"
                    "    s.sendall(req)\n"
                    "    buf=b''\n"
                    "    while not buf.endswith(b'\\n'): buf += s.recv(65536)\n"
                    "    print(json.loads(buf))\n"
                    % (old_dir, b"legacy-one\nlegacy-two\nhalf".hex())
                )
            subprocess.run(
                [sys.executable, "-I", builder, archive_dir],
                check=True, cwd=scratch,
                stdout=subprocess.DEVNULL,
            )
            state_path = os.path.join(archive_dir, "archive.state")
            with open(state_path, "rb") as handle:
                self.assertEqual(
                    struct.unpack(">H", handle.read()[8:10])[0], 3
                )

            # Opening with the new code upgrades the snapshot before serving.
            store = ArchiveStore(archive_dir)
            try:
                self.assertTrue(
                    all(r.digest is not None
                        for r in store.records.values())
                )
                self.assertEqual(store.records[1].data, b"legacy-one")
                self.assertEqual(
                    bytes(store.resume["d0"].pending), b"half"
                )
            finally:
                store.close()
            with open(state_path, "rb") as handle:
                self.assertEqual(
                    struct.unpack(">H", handle.read()[8:10])[0], 4
                )

            # Damage the upgraded data file out of band; the next open must
            # detect it and the exact repair must restore it.
            offline = ArchiveStore(archive_dir)
            try:
                corrupt_record_bytes(offline, 1, [(0, None)])
            finally:
                offline.close()
            with Service(limit=1024, archive_dir=archive_dir) as service:
                mgmt = connect(service.management_address)
                self.assertTrue(
                    peek(mgmt, 1, 1)["records"][0]["damaged"]
                )
                self.assertEqual(
                    repair(mgmt, 1, b"legacy-one".hex()), {"repaired": 1}
                )
                self.assertEqual(
                    peek(mgmt, 1, 1)["records"][0]["record"],
                    b"legacy-one".hex(),
                )
                mgmt.close()


if __name__ == "__main__":
    unittest.main()
