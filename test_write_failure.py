"""Tests for online write rejection isolation and the management peek op.

A journal commit can accept part of its bytes and then fail with ENOSPC.
The store must treat that as if the request never ran: no id consumption, no
window/profile/resume change, a reusable TCP connection and an identical
retry once the disk fault clears.  The read-only peek view must remain
available while such a write is blocked on the disk.
"""

import errno
import json
import os
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest

from archive import (
    JOURNAL_MAGIC,
    MAX_PAGE_COUNT,
    WINDOW_SIZE,
    ArchiveStore,
    _Fault,
)
from handoff import Service


HERE = os.path.dirname(os.path.abspath(__file__))


def connect(address):
    sock = socket.create_connection(address, timeout=5)
    sock.settimeout(5)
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


def reload_op(sock, expected, delimiter):
    return op(sock, op="reload", expected=expected,
              delimiter=delimiter)


def resume(sock, device, offset, data):
    return op(sock, op="resume_feed", device=device,
              offset=offset, data=data.hex())


def peek(mgmt, start, count):
    return op(mgmt, op="peek", start=start, count=count)


def read_page(mgmt, reader, start, count):
    return op(mgmt, op="read", reader=reader, start=start, count=count)


def ack_page(mgmt, reader, page):
    return op(mgmt, op="ack", reader=reader, page=page)


def wait_for(path, timeout=5):
    deadline = time.time() + timeout
    while not os.path.exists(path) and time.time() < deadline:
        time.sleep(0.01)
    if not os.path.exists(path):
        raise AssertionError(f"gate {path} never appeared")


def journal_committed_length(path):
    """Parse prefix of complete journal entries (header + whole frames)."""
    with open(path, "rb") as journal_file:
        data = journal_file.read()
    header = len(JOURNAL_MAGIC) + 8
    position = header
    while position < len(data):
        if position + 4 > len(data):
            break
        (length,) = struct.unpack(">I", data[position:position + 4])
        if length < 1 or position + 4 + length > len(data):
            break
        position += 4 + length
    return position, len(data)


class FeedWriteIsolationTests(unittest.TestCase):
    def _arm_fault(self, service, fail_commit, gate_dir, partial=4):
        arrived = os.path.join(gate_dir, "arrived")
        gate = os.path.join(gate_dir, "gate")
        service.archive.fault = _Fault(
            fail_commit=fail_commit,
            partial_bytes=partial,
            error=errno.ENOSPC,
            gate=gate,
            arrived=arrived,
        )
        return arrived, gate

    def test_partial_write_is_rejected_and_identical_retry_commits(self):
        with tempfile.TemporaryDirectory() as archive_dir, \
                tempfile.TemporaryDirectory() as gate_dir:
            with Service(limit=1024, archive_dir=archive_dir) as service:
                dev = connect(service.device_address)
                mgmt = connect(service.management_address)

                # Fill the full 512-record window.
                for base in range(0, WINDOW_SIZE, 64):
                    payload = b"".join(
                        f"rec-{base + i:04d}".encode() + b"\n"
                        for i in range(64)
                    )
                    self.assertEqual(
                        feed(dev, payload)["archive_ids"],
                        list(range(base + 1, base + 65)),
                    )
                self.assertEqual(service.archive.next_id, 513)

                # A half record acknowledged on the connection (no id, no
                # durable commit).
                self.assertEqual(
                    feed(dev, b"partial-old"),
                    {"records": [], "archive_ids": []},
                )

                # Reload changes the generation: one profile commit (commit 9
                # after the eight 64-record batch commits).
                self.assertEqual(
                    reload_op(dev, expected=0, delimiter=0),
                    {"generation": 1, "delimiter": 0},
                )

                # This feed completes the gen-0 half record and starts a
                # gen-1 record.  Arm a fault that writes a few bytes then
                # blocks before failing with ENOSPC.  Nine commits have
                # already fsynced, so the next one is commit 10.
                combined = b"\nnew-gen\x00"
                arrived, gate = self._arm_fault(service, 10, gate_dir,
                                                partial=4)

                reply_box = {}

                def send_failing_feed():
                    reply_box["reply"] = feed(dev, combined)

                writer = threading.Thread(target=send_failing_feed)
                writer.start()
                wait_for(arrived)

                # While the write is in flight, peek must stay responsive and
                # show only the old committed window (ids 1..512).
                start = time.monotonic()
                first_page = peek(mgmt, 1, 1)
                elapsed = time.monotonic() - start
                self.assertLess(elapsed, 1.0)
                self.assertEqual(first_page["records"][0]["id"], 1)
                # The new ids 513/514 are not visible yet and there is no gap.
                missing = peek(mgmt, 513, 2)
                self.assertEqual(missing, {"records": []})
                around = peek(mgmt, 510, 4)
                self.assertEqual(
                    [item["id"] for item in around["records"]],
                    [510, 511, 512],
                )

                # Release the disk call so it fails with ENOSPC.
                open(gate, "w").close()
                writer.join(timeout=5)
                self.assertFalse(writer.is_alive())
                self.assertEqual(
                    reply_box["reply"], {"error": "archive write failed"}
                )

                # Nothing was consumed: ids and profile keep the pre-request
                # state, and the torn bytes are not part of the journal.
                self.assertEqual(service.archive.next_id, 513)
                self.assertEqual(service.archive.profile, (1, 0))
                self.assertNotIn(513, service.archive.records)
                journal_path = os.path.join(archive_dir, "archive.journal")
                committed, total = journal_committed_length(journal_path)
                self.assertEqual(committed, total)

                # The connection still works.  Clear the fault and resend the
                # exact same bytes: both original records commit with
                # consecutive ids and their original generations/bytes.
                service.archive.fault = None
                retried = feed(dev, combined)
                self.assertEqual(retried["archive_ids"], [513, 514])
                self.assertEqual(retried["records"], [
                    {"generation": 0, "record": b"partial-old".hex()},
                    {"generation": 1, "record": b"new-gen".hex()},
                ])
                self.assertEqual(service.archive.next_id, 515)

                # peek now sees the new window.
                fresh = peek(mgmt, 513, 2)
                self.assertEqual(
                    [item["id"] for item in fresh["records"]], [513, 514]
                )
                self.assertEqual(
                    fresh["records"][0]["record"], b"partial-old".hex()
                )
                self.assertEqual(
                    fresh["records"][1]["generation"], 1
                )
                # Window advanced: ids 1..2 slid out (next id 515 -> first
                # window id is 515-512=3).
                gap = peek(mgmt, 2, 1)
                self.assertEqual(gap, {"error": "archive gap", "first": 3})
                self.assertEqual(
                    [r["id"] for r in peek(mgmt, 3, 1)["records"]], [3]
                )

                dev.close()
                mgmt.close()

            # Reopen the store: the failed request left no trace and the
            # journal parses cleanly without a torn tail.
            store = ArchiveStore(archive_dir)
            try:
                self.assertEqual(store.next_id, 515)
                self.assertEqual(store.profile, (1, 0))
                self.assertEqual(
                    [store.records[i].data for i in (513, 514)],
                    [b"partial-old", b"new-gen"],
                )
            finally:
                store.close()

    def test_failed_reload_keeps_generation_and_connection(self):
        with tempfile.TemporaryDirectory() as archive_dir, \
                tempfile.TemporaryDirectory() as gate_dir:
            arrived = os.path.join(gate_dir, "arrived")
            gate = os.path.join(gate_dir, "gate")
            with Service(limit=1024, archive_dir=archive_dir) as service:
                dev = connect(service.device_address)
                feed(dev, b"seed\n")
                # One commit fsynced; the reload's profile entry is commit 2.
                service.archive.fault = _Fault(
                    fail_commit=2, partial_bytes=2,
                    error=errno.ENOSPC, gate=gate, arrived=arrived,
                )

                box = {}

                def send():
                    box["reply"] = reload_op(dev, 0, 0)

                thread = threading.Thread(target=send)
                thread.start()
                wait_for(arrived)
                open(gate, "w").close()
                thread.join(timeout=5)
                self.assertEqual(
                    box["reply"], {"error": "archive write failed"}
                )
                service.archive.fault = None

                # Generation did not advance: the same expected value is still
                # accepted, and the connection remains usable.
                self.assertEqual(service.archive.profile, (0, 10))
                ok = reload_op(dev, 0, 0)
                self.assertEqual(ok, {"generation": 1, "delimiter": 0})
                self.assertEqual(service.archive.profile, (1, 0))
                # No id was consumed by the failed reload.
                self.assertEqual(service.archive.next_id, 2)
                dev.close()


    def test_failed_feed_rolls_back_oversized_discard_and_generation(self):
        with tempfile.TemporaryDirectory() as archive_dir, \
                tempfile.TemporaryDirectory() as gate_dir:
            arrived = os.path.join(gate_dir, "arrived")
            gate = os.path.join(gate_dir, "gate")
            with Service(limit=1024, archive_dir=archive_dir) as service:
                dev = connect(service.device_address)
                # Bind a half record in generation 0.
                self.assertEqual(
                    feed(dev, b"half"), {"records": [], "archive_ids": []}
                )

                # Trigger an oversized discard and also swallow bytes; the
                # request completes one good record so it journals (commit 1).
                payload = b"\n" + b"Z" * 1025
                response = feed(dev, payload)
                self.assertEqual(response["archive_ids"], [1])
                self.assertTrue(
                    any("error" in item for item in response["records"])
                )
                # The discard is still active, waiting for its delimiter.
                self.assertEqual(service.archive.next_id, 2)

                # Next request ends the discard but only produces an error
                # item -> no records, hence no journal commit.  To force a
                # failing durable write, include a fresh good record too.
                service.archive.fault = _Fault(
                    fail_commit=2, partial_bytes=2,
                    error=errno.ENOSPC, gate=gate, arrived=arrived,
                )
                box = {}

                def send():
                    box["reply"] = feed(dev, b"\ngood\n")

                thread = threading.Thread(target=send)
                thread.start()
                wait_for(arrived)
                open(gate, "w").close()
                thread.join(timeout=5)
                self.assertEqual(
                    box["reply"], {"error": "archive write failed"}
                )
                service.archive.fault = None

                # Numbering untouched and the connection framer rolled back:
                # the discard is still active and the same bytes, retried,
                # yield the same single id (2) instead of skipping to 3.
                self.assertEqual(service.archive.next_id, 2)
                retried = feed(dev, b"\ngood\n")
                self.assertEqual(retried["archive_ids"], [2])
                self.assertEqual(
                    retried["records"][-1],
                    {"generation": 0, "record": b"good".hex()},
                )
                self.assertEqual(service.archive.next_id, 3)
                dev.close()


class ResumeWriteIsolationTests(unittest.TestCase):
    def test_resume_short_write_leaves_position_and_framer_untouched(self):
        with tempfile.TemporaryDirectory() as archive_dir, \
                tempfile.TemporaryDirectory() as gate_dir:
            arrived = os.path.join(gate_dir, "arrived")
            gate = os.path.join(gate_dir, "gate")
            with Service(archive_dir=archive_dir) as service:
                dev = connect(service.device_address)

                half = resume(dev, "d0", 0, b"half")
                self.assertEqual(half, {
                    "records": [], "archive_ids": [], "next_offset": 4,
                })

                # The half-record resume already made one durable commit;
                # the completing request is the next commit.
                service.archive.fault = _Fault(
                    fail_commit=2, partial_bytes=3,
                    error=errno.ENOSPC, gate=gate, arrived=arrived,
                )
                box = {}

                def send():
                    box["reply"] = resume(dev, "d0", 4, b"\nrest\n")

                thread = threading.Thread(target=send)
                thread.start()
                wait_for(arrived)
                open(gate, "w").close()
                thread.join(timeout=5)
                self.assertEqual(
                    box["reply"], {"error": "archive write failed"}
                )
                service.archive.fault = None

                # Position, half record and numbering are unchanged.
                state = service.archive.resume_states()["d0"]
                self.assertEqual(state.offset, 4)
                self.assertEqual(state.pending, b"half")
                self.assertIsNotNone(state.active)
                self.assertEqual(service.archive.next_id, 1)

                # Replaying the previously successful half request returns its
                # original half reply on the same connection.
                self.assertEqual(
                    resume(dev, "d0", 0, b"half"), half
                )

                # Retrying the failed request now commits exactly one record
                # with one consecutive id.
                completed = resume(dev, "d0", 4, b"\nrest\n")
                self.assertEqual(completed, {
                    "records": [
                        {"generation": 0, "record": b"half".hex()},
                        {"generation": 0, "record": b"rest".hex()},
                    ],
                    "archive_ids": [1, 2],
                    "next_offset": 10,
                })
                self.assertEqual(service.archive.next_id, 3)
                dev.close()

    def test_failed_resume_is_invisible_after_forced_exit_and_restart(self):
        with tempfile.TemporaryDirectory() as archive_dir, \
                tempfile.TemporaryDirectory() as gate_dir:
            arrived = os.path.join(gate_dir, "arrived")
            gate = os.path.join(gate_dir, "gate")
            port, mgmt_port = 7960, 7961

            def start(fault_env=None):
                env = dict(os.environ)
                if fault_env:
                    env["ARCHIVE_FAULT"] = fault_env
                proc = subprocess.Popen(
                    [sys.executable, "-I",
                     os.path.join(HERE, "handoff.py"),
                     "--archive-dir", archive_dir,
                     "--port", str(port),
                     "--management-port", str(mgmt_port)],
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                    start_new_session=True, env=env,
                )
                deadline = time.time() + 10
                while time.time() < deadline:
                    try:
                        socket.create_connection(
                            ("127.0.0.1", port), timeout=.5
                        ).close()
                        break
                    except OSError:
                        time.sleep(.1)
                else:
                    proc.kill()
                    self.fail("service did not start")
                return proc

            def kill(proc):
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
                proc.wait()

            # Phase 1: acknowledge a half record on d0, then force a
            # short-write failure on the completing request and SIGKILL.
            fault = (
                f"fail=2,partial=3,errno={errno.ENOSPC},"
                f"gate={gate},arrived={arrived}"
            )
            proc = start(fault_env=fault)
            try:
                dev = connect(("127.0.0.1", port))
                half_reply = resume(dev, "d0", 0, b"half")
                self.assertEqual(half_reply["next_offset"], 4)

                box = {}

                def send():
                    box["reply"] = resume(dev, "d0", 4, b"\nrest\n")

                thread = threading.Thread(target=send)
                thread.start()
                wait_for(arrived)
                open(gate, "w").close()
                thread.join(timeout=5)
                self.assertEqual(
                    box["reply"], {"error": "archive write failed"}
                )
                dev.close()
            finally:
                kill(proc)

            # Phase 2: restart with no fault.  The failed batch must be
            # entirely absent: position 4 with the half record, next id 1.
            proc = start()
            try:
                dev = connect(("127.0.0.1", port))
                # Replay the last successful request: original half reply.
                self.assertEqual(
                    resume(dev, "d0", 0, b"half"), half_reply
                )
                # Complete the previously failed request: one consecutive id
                # for the now-complete record(s), no numbering hole.
                completed = resume(dev, "d0", 4, b"\nrest\n")
                self.assertEqual(completed["archive_ids"], [1, 2])
                self.assertEqual(completed["next_offset"], 10)
                self.assertEqual(completed["records"], [
                    {"generation": 0, "record": b"half".hex()},
                    {"generation": 0, "record": b"rest".hex()},
                ])
                dev.close()
            finally:
                kill(proc)

            store = ArchiveStore(archive_dir)
            try:
                self.assertEqual(store.next_id, 3)
                self.assertEqual(store.resume["d0"].offset, 10)
                self.assertIsNone(store.resume["d0"].active)
            finally:
                store.close()


class CompactionDiskFullTests(unittest.TestCase):
    def test_appends_during_full_disk_survive_recovery_and_restart(self):
        # A compaction whose journal reset fails with ENOSPC must not cause
        # later appends (still landing in the old-token journal) to be lost
        # when the disk recovers and the journal is finally replaced.
        with tempfile.TemporaryDirectory() as archive_dir:
            store = ArchiveStore(archive_dir)
            try:
                for _ in range(560):
                    store.commit_device_result({
                        "records": [
                            {"generation": 0, "record": ("52" * 1024)}
                        ]
                    })
                self.assertEqual(store.next_id, 561)

                real_reset = store._write_new_journal

                def always_fail(token):
                    raise OSError(errno.ENOSPC, "simulated full disk")

                store._write_new_journal = always_fail
                store._journal_bytes = 10 ** 9  # force a compaction attempt
                store.commit_device_result({
                    "records": [{"generation": 0, "record": b"x".hex()}]
                })
                for byte in (b"a", b"b", b"c"):
                    store.commit_device_result({
                        "records": [
                            {"generation": 0, "record": byte.hex()}
                        ]
                    })
                self.assertEqual(store.next_id, 565)
                self.assertIsNotNone(store._pending_reset_token)

                # Disk recovers: the next commit heals via a fresh snapshot
                # that includes every append made while the disk was full.
                store._write_new_journal = real_reset
                store.commit_device_result({
                    "records": [{"generation": 0, "record": b"z".hex()}]
                })
                self.assertIsNone(store._pending_reset_token)
            finally:
                store.close()

            reopened = ArchiveStore(archive_dir)
            try:
                self.assertEqual(reopened.next_id, 566)
                for record_id, byte in (
                    (561, b"x"), (562, b"a"), (563, b"b"),
                    (564, b"c"), (565, b"z"),
                ):
                    self.assertEqual(reopened.records[record_id].data, byte)
            finally:
                reopened.close()


class PeekProtocolTests(unittest.TestCase):
    def test_peek_windows_gaps_empty_and_validation(self):
        with tempfile.TemporaryDirectory() as archive_dir:
            with Service(limit=1024, archive_dir=archive_dir) as service:
                dev = connect(service.device_address)
                mgmt = connect(service.management_address)
                feed(dev, b"one\ntwo\nthree\n")

                self.assertEqual(
                    [r["id"] for r in peek(mgmt, 1, 2)["records"]],
                    [1, 2],
                )
                self.assertEqual(
                    peek(mgmt, 2, 10)["records"][0]["record"],
                    b"two".hex(),
                )
                # A not-yet-existing id returns an empty records list.
                self.assertEqual(peek(mgmt, 99, 4), {"records": []})

                # Slide the window so id 1 leaves it.
                for i in range(WINDOW_SIZE):
                    feed(dev, b"x\n")
                gap = peek(mgmt, 1, 1)
                self.assertEqual(
                    gap, {"error": "archive gap", "first": 4}
                )

                # Invalid parameters.
                for bad in (
                    {"start": 0, "count": 1},
                    {"start": -3, "count": 1},
                    {"start": 1.5, "count": 1},
                    {"start": True, "count": 1},
                    {"start": 1, "count": 0},
                    {"start": 1, "count": 257},
                    {"start": 1, "count": "8"},
                ):
                    self.assertIn("error", op(mgmt, op="peek", **bad))
                dev.close()
                mgmt.close()

    def test_peek_does_not_pin_or_acknowledge_pages(self):
        with tempfile.TemporaryDirectory() as archive_dir:
            with Service(limit=1024, archive_dir=archive_dir) as service:
                dev = connect(service.device_address)
                mgmt = connect(service.management_address)
                feed(dev, b"a\nb\nc\nd\n")

                # peek never returns a page token and never pins.
                peeped = peek(mgmt, 1, MAX_PAGE_COUNT)
                self.assertNotIn("page", peeped)
                self.assertEqual(
                    [r["id"] for r in peeped["records"]], [1, 2, 3, 4]
                )

                # A real read still gets a fresh token for reader a.
                page = read_page(mgmt, "a", 1, 2)
                token = page["page"]
                self.assertEqual(
                    [r["id"] for r in page["records"]], [1, 2]
                )

                # peek still ignores reader pages entirely.
                again = peek(mgmt, 3, 2)
                self.assertEqual(
                    [r["id"] for r in again["records"]], [3, 4]
                )

                # The pinned page still exists and ack works normally.
                repeat = read_page(mgmt, "a", 999, 1)
                self.assertEqual(repeat["page"], token)
                self.assertEqual(
                    ack_page(mgmt, "a", token), {"acked": True}
                )
                self.assertEqual(
                    ack_page(mgmt, "a", token),
                    {"error": "unknown page"},
                )
                dev.close()
                mgmt.close()

    def test_peek_is_not_blocked_by_in_flight_commit_lock(self):
        # Directly hold the writer commit lock and confirm a peek answers
        # using only the state lock, well within the one-second budget.
        with tempfile.TemporaryDirectory() as archive_dir:
            store = ArchiveStore(archive_dir)
            try:
                store.commit_device_result({
                    "records": [
                        {"generation": 0, "record": b"z".hex()}
                    ]
                })
                acquired = threading.Event()
                release = threading.Event()

                def hold_commit_lock():
                    with store._commit_lock:
                        acquired.set()
                        release.wait(timeout=5)

                thread = threading.Thread(target=hold_commit_lock)
                thread.start()
                acquired.wait(timeout=5)
                try:
                    start = time.monotonic()
                    response = store.peek(1, 1)
                    elapsed = time.monotonic() - start
                    self.assertLess(elapsed, 1.0)
                    self.assertEqual(
                        [r["id"] for r in response["records"]], [1]
                    )
                finally:
                    release.set()
                    thread.join()
            finally:
                store.close()


if __name__ == "__main__":
    unittest.main()
