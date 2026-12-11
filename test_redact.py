"""Tests for the management ``redact`` operation.

Redaction removes the content of specific archived records while preserving
their ids, generations, positions and archive ordering.  It must reach the
current window, outstanding read pages and fixed-device last replies in one
atomic batch, survive a restart of the whole service group, and leave no
recoverable copy of the selected content anywhere on disk.
"""

import errno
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
    WINDOW_SIZE,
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


def redact(mgmt, ids):
    return op(mgmt, op="redact", ids=ids)


def read_page(mgmt, reader, start, count):
    return op(mgmt, op="read", reader=reader, start=start, count=count)


def peek(mgmt, start, count):
    return op(mgmt, op="peek", start=start, count=count)


def directory_bytes(path):
    total = b""
    for root, _dirs, files in os.walk(path):
        for name in files:
            with open(os.path.join(root, name), "rb") as handle:
                total += handle.read()
    return total


def wait_for(path, timeout=5):
    deadline = time.time() + timeout
    while not os.path.exists(path) and time.time() < deadline:
        time.sleep(0.01)
    if not os.path.exists(path):
        raise AssertionError(f"gate {path} never appeared")


class RedactProtocolTests(unittest.TestCase):
    def test_basic_redaction_marks_read_and_peek_without_touching_others(self):
        with tempfile.TemporaryDirectory() as archive_dir:
            with Service(limit=1024, archive_dir=archive_dir) as service:
                dev = connect(service.device_address)
                mgmt = connect(service.management_address)
                feed(dev, b"one\ntwo\nthree\n")

                page = read_page(mgmt, "a", 1, 3)
                token = page["page"]
                self.assertEqual(redact(mgmt, [2]), {"redacted": [2]})

                # Outstanding page keeps its token; only id 2 is redacted.
                again = read_page(mgmt, "a", 1, 3)
                self.assertEqual(again["page"], token)
                self.assertEqual(again["records"], [
                    {"id": 1, "generation": 0, "record": b"one".hex()},
                    {"id": 2, "generation": 0, "record": None,
                     "redacted": True},
                    {"id": 3, "generation": 0, "record": b"three".hex()},
                ])

                # peek observes the same committed state.
                viewed = peek(mgmt, 1, 3)
                self.assertIsNone(viewed["records"][1]["record"])
                self.assertTrue(viewed["records"][1]["redacted"])
                self.assertEqual(viewed["records"][0]["record"], b"one".hex())

                # Ack still works and releasing the page keeps the redaction.
                self.assertEqual(
                    op(mgmt, op="ack", reader="a", page=token), {"acked": True}
                )
                self.assertTrue(
                    peek(mgmt, 2, 1)["records"][0]["redacted"]
                )

                # Idempotent: resubmitting a still-in-scope redacted id
                # succeeds with the same shape.
                self.assertEqual(redact(mgmt, [2]), {"redacted": [2]})
                dev.close()
                mgmt.close()

    def test_invalid_parameters_and_out_of_scope_ids_change_nothing(self):
        with tempfile.TemporaryDirectory() as archive_dir:
            with Service(limit=1024, archive_dir=archive_dir) as service:
                dev = connect(service.device_address)
                mgmt = connect(service.management_address)
                feed(dev, b"a\nb\nc\n")

                for bad in (
                    None, [], "1", [0], [-1], [True], [1.5], [1, 1],
                    list(range(1, 34)), [4], [999999],
                ):
                    reply = op(mgmt, op="redact", ids=bad)
                    self.assertIn("error", reply)

                self.assertEqual(redact(mgmt, [99]), {"error": "unknown record"})
                self.assertEqual(redact(mgmt, [2, 99]), {"error": "unknown record"})

                # Nothing changed.
                viewed = peek(mgmt, 1, 3)
                self.assertEqual([r["record"] is None for r in viewed["records"]],
                                 [False, False, False])

                # Order is preserved from the request, not sorted.
                self.assertEqual(
                    redact(mgmt, [3, 1]), {"redacted": [3, 1]}
                )
                dev.close()
                mgmt.close()

    def test_out_of_window_ids_reachable_via_page_and_resume_reply(self):
        with tempfile.TemporaryDirectory() as archive_dir:
            with Service(limit=1024, archive_dir=archive_dir) as service:
                dev = connect(service.device_address)
                mgmt = connect(service.management_address)

                first = resume(dev, "d0", 0, b"d0a\nd0b\n")
                self.assertEqual(first["archive_ids"], [1, 2])

                record = b"F" * 1024 + b"\n"
                for _ in range(WINDOW_SIZE + 100):
                    feed(dev, record)

                # Slide ids 1 and 2 well out of the window.
                for _ in range(WINDOW_SIZE + 100):
                    feed(dev, b"g\n")

                page = read_page(mgmt, "a", 1, 1)
                self.assertEqual(page, {"error": "archive gap",
                                        "first": service.archive.next_id - 512})

                # The pinned page keeps an old id redactable.
                window_first = service.archive.next_id - WINDOW_SIZE
                held = read_page(mgmt, "a", window_first, 256)
                held_id = held["records"][10]["id"]
                for _ in range(300):
                    feed(dev, b"h\n")
                self.assertEqual(
                    redact(mgmt, [held_id, 1]),
                    {"redacted": [held_id, 1]},
                )
                again = read_page(mgmt, "a", 1, 1)
                self.assertEqual(again["page"], held["page"])
                target = [r for r in again["records"] if r["id"] == held_id][0]
                self.assertTrue(target["redacted"])

                dev.close()
                mgmt.close()

    def test_resume_replay_keeps_ids_and_offset_but_hides_content(self):
        with tempfile.TemporaryDirectory() as archive_dir:
            with Service(limit=1024, archive_dir=archive_dir) as service:
                dev = connect(service.device_address)
                mgmt = connect(service.management_address)

                reply = resume(dev, "d0", 0, b"aa\nbb\nhalf")
                self.assertEqual(reply["archive_ids"], [1, 2])
                for _ in range(WINDOW_SIZE + 50):
                    feed(dev, b"z\n")

                self.assertEqual(redact(mgmt, [1]), {"redacted": [1]})

                replay = resume(dev, "d0", 0, b"aa\nbb\nhalf")
                self.assertEqual(replay["archive_ids"], [1, 2])
                self.assertEqual(replay["next_offset"], reply["next_offset"])
                self.assertEqual(replay["records"], [
                    {"generation": 0, "record": None, "redacted": True},
                    {"generation": 0, "record": b"bb".hex()},
                ])

                # Same start, different bytes is still a position conflict and
                # advances nothing.
                before = service.archive.resume_states()["d0"].offset
                self.assertEqual(
                    resume(dev, "d0", 0, b"aa\ncc\nhalf"),
                    {"error": "offset mismatch", "next_offset": before},
                )
                # Completing the half record continues numbering contiguously.
                completed = resume(dev, "d0", reply["next_offset"], b"!\n")
                self.assertEqual(completed["records"],
                                 [{"generation": 0,
                                   "record": b"half!".hex()}])
                dev.close()
                mgmt.close()


class RedactDurabilityTests(unittest.TestCase):
    def test_redaction_survives_sigkill_and_leaves_no_recoverable_copy(self):
        secret = b"SUPER-SECRET-VALUE-42"
        with tempfile.TemporaryDirectory() as archive_dir:
            proc = subprocess.Popen(
                [sys.executable, "-I", os.path.join(HERE, "handoff.py"),
                 "--archive-dir", archive_dir,
                 "--port", "7960", "--management-port", "7961"],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
            group = os.getpgid(proc.pid)
            try:
                deadline = time.time() + 10
                while time.time() < deadline:
                    try:
                        socket.create_connection(
                            ("127.0.0.1", 7960), timeout=.5).close()
                        break
                    except OSError:
                        time.sleep(.1)

                dev = connect(("127.0.0.1", 7960))
                mgmt = connect(("127.0.0.1", 7961))
                feed(dev, b"keep\n" + secret + b"\nother\n")
                page = read_page(mgmt, "a", 1, 3)
                token = page["page"]
                self.assertEqual(redact(mgmt, [2]), {"redacted": [2]})
                # The reply has been received; from here no copy may remain.
                self.assertNotIn(secret, directory_bytes(archive_dir))
            finally:
                os.killpg(group, signal.SIGKILL)
                proc.wait()

            # Still gone after the forced exit.
            self.assertNotIn(secret, directory_bytes(archive_dir))

            # Restart and confirm the token, the survivor and the redaction.
            proc = subprocess.Popen(
                [sys.executable, "-I", os.path.join(HERE, "handoff.py"),
                 "--archive-dir", archive_dir,
                 "--port", "7960", "--management-port", "7961"],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
            group = os.getpgid(proc.pid)
            try:
                deadline = time.time() + 10
                while time.time() < deadline:
                    try:
                        socket.create_connection(
                            ("127.0.0.1", 7960), timeout=.5).close()
                        break
                    except OSError:
                        time.sleep(.1)
                mgmt = connect(("127.0.0.1", 7961))
                restored = read_page(mgmt, "a", 1, 1)
                self.assertEqual(restored["page"], token)
                records = read_page(mgmt, "a", 1, 3)["records"]
                self.assertEqual(records[0]["record"], b"keep".hex())
                self.assertEqual(records[1]["record"], None)
                self.assertTrue(records[1]["redacted"])
                self.assertEqual(records[2]["record"], b"other".hex())
                self.assertNotIn(secret, directory_bytes(archive_dir))
            finally:
                os.killpg(group, signal.SIGKILL)
                proc.wait()

    def test_redaction_survives_data_file_compaction(self):
        secret = b"COMPACT-ME-SECRET-99"
        with tempfile.TemporaryDirectory() as archive_dir:
            store = ArchiveStore(archive_dir)
            try:
                full = b"Q" * 1024
                for index in range(1, 103):
                    body = secret if index == 100 else full
                    store.commit_device_result({
                        "records": [{"generation": 0, "record": body.hex()}]
                    })
                self.assertEqual(store.redact([100]), {"redacted": [100]})
                # Push well past the data-file rewrite threshold.
                for _ in range(1500):
                    store.commit_device_result({
                        "records": [{"generation": 0, "record": full.hex()}]
                    })
                self.assertGreater(store._data_size, 0)
            finally:
                store.close()

            self.assertNotIn(secret, directory_bytes(archive_dir))
            self.assertLessEqual(
                sum(
                    os.path.getsize(os.path.join(archive_dir, name))
                    for name in os.listdir(archive_dir)
                ),
                int(1.75 * 1024 * 1024),
            )

    def test_failed_redaction_commit_changes_nothing_and_can_retry(self):
        with tempfile.TemporaryDirectory() as archive_dir, \
                tempfile.TemporaryDirectory() as gate_dir:
            arrived = os.path.join(gate_dir, "arrived")
            gate = os.path.join(gate_dir, "gate")
            with Service(limit=1024, archive_dir=archive_dir) as service:
                dev = connect(service.device_address)
                mgmt = connect(service.management_address)
                feed(dev, b"one\ntwo\nthree\n")
                service.archive.fault = _Fault(
                    fail_commit=2, partial_bytes=3,
                    error=errno.ENOSPC, gate=gate, arrived=arrived,
                )
                box = {}

                def send():
                    box["reply"] = redact(mgmt, [2])

                thread = threading.Thread(target=send)
                thread.start()
                wait_for(arrived)
                open(gate, "w").close()
                thread.join(timeout=5)
                self.assertEqual(box["reply"], {"error": "archive write failed"})

                service.archive.fault = None
                self.assertEqual(
                    [r["record"] is None
                     for r in peek(mgmt, 1, 3)["records"]],
                    [False, False, False],
                )
                # An identical retry commits normally.
                self.assertEqual(redact(mgmt, [2]), {"redacted": [2]})
                records = peek(mgmt, 1, 3)["records"]
                self.assertIsNone(records[1]["record"])
                self.assertTrue(records[1]["redacted"])
                self.assertNotIn("redacted", records[0])
                dev.close()
                mgmt.close()

    def test_redaction_does_not_rewrite_the_record_store(self):
        # The exclusive redaction request's own write volume must stay small
        # even with a full window (the acceptance budget is 256 KiB).
        with tempfile.TemporaryDirectory() as archive_dir:
            proc = subprocess.Popen(
                [sys.executable, "-I", os.path.join(HERE, "handoff.py"),
                 "--archive-dir", archive_dir,
                 "--port", "7962", "--management-port", "7963"],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
            group = os.getpgid(proc.pid)
            try:
                deadline = time.time() + 10
                while time.time() < deadline:
                    try:
                        socket.create_connection(
                            ("127.0.0.1", 7962), timeout=.5).close()
                        break
                    except OSError:
                        time.sleep(.1)
                dev = connect(("127.0.0.1", 7962))
                mgmt = connect(("127.0.0.1", 7963))
                record = b"R" * 1024 + b"\n"
                for _ in range(WINDOW_SIZE):
                    feed(dev, record)
                time.sleep(.2)

                before = _group_wchar(group)
                self.assertEqual(redact(mgmt, [100]), {"redacted": [100]})
                delta = _group_wchar(group) - before
                self.assertLessEqual(delta, 256 * 1024)
            finally:
                os.killpg(group, signal.SIGTERM)
                proc.wait()


def _group_pids(process_group):
    pids = []
    for name in os.listdir("/proc"):
        if not name.isdigit():
            continue
        try:
            with open(f"/proc/{name}/stat") as stat_file:
                fields = stat_file.read().split()
            if int(fields[4]) == process_group:
                pids.append(int(name))
        except (FileNotFoundError, ProcessLookupError, ValueError):
            pass
    return pids


def _group_wchar(process_group):
    total = 0
    for pid in _group_pids(process_group):
        try:
            with open(f"/proc/{pid}/io") as io_file:
                for line in io_file:
                    if line.startswith("wchar"):
                        total += int(line.split()[1])
        except (FileNotFoundError, ProcessLookupError):
            pass
    return total


if __name__ == "__main__":
    unittest.main()
