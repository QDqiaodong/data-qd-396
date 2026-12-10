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

from handoff import Service
from archive import ArchiveStore, RESUME_DEVICES


HERE = os.path.dirname(os.path.abspath(__file__))


def connect(address):
    sock = socket.create_connection(address, timeout=5)
    sock.settimeout(5)
    return sock


def send_line(sock, obj):
    sock.sendall(json.dumps(obj).encode() + b'\n')


def read_json(sock):
    chunks = []
    while True:
        chunk = sock.recv(65536)
        if not chunk:
            raise ConnectionError('connection closed')
        chunks.append(chunk)
        if chunk.endswith(b'\n'):
            break
    return json.loads(b''.join(chunks))


def resume(sock, device, offset, data):
    send_line(sock, {'op': 'resume_feed', 'device': device,
                     'offset': offset, 'data': data.hex()})
    return read_json(sock)


def feed(sock, data):
    send_line(sock, {'op': 'feed', 'data': data.hex()})
    return read_json(sock)


def reload_op(sock, expected, delimiter):
    send_line(sock, {'op': 'reload', 'expected': expected,
                     'delimiter': delimiter})
    return read_json(sock)


def safe_reload(sock, expected, delimiter):
    send_line(sock, {'op': 'safe_reload', 'expected': expected,
                     'delimiter': delimiter})
    return read_json(sock)


def directory_size(path):
    total = 0
    for root, _dirs, files in os.walk(path):
        for name in files:
            total += os.path.getsize(os.path.join(root, name))
    return total


class ResumeProtocolTests(unittest.TestCase):
    def test_positions_partial_records_replays_and_conflicts(self):
        with tempfile.TemporaryDirectory() as archive_dir:
            with Service(archive_dir=archive_dir) as service:
                dev = connect(service.device_address)

                first = resume(dev, 'd0', 0, b'ab\n')
                self.assertEqual(first, {
                    'records': [{'generation': 0, 'record': '6162'}],
                    'archive_ids': [1],
                    'next_offset': 3,
                })

                # Every accepted byte counts, including half records.
                half = resume(dev, 'd0', 3, b'xy')
                self.assertEqual(half, {
                    'records': [], 'archive_ids': [], 'next_offset': 5,
                })

                # Exact replay of the most recent successful request.
                self.assertEqual(resume(dev, 'd0', 3, b'xy'), half)

                # Same start, different bytes is a conflict and advances
                # nothing.
                self.assertEqual(
                    resume(dev, 'd0', 3, b'xz'),
                    {'error': 'offset mismatch', 'next_offset': 5},
                )

                # Partial resend and skipped bytes are conflicts.
                self.assertEqual(
                    resume(dev, 'd0', 4, b'y'),
                    {'error': 'offset mismatch', 'next_offset': 5},
                )
                self.assertEqual(
                    resume(dev, 'd0', 6, b'z\n'),
                    {'error': 'offset mismatch', 'next_offset': 5},
                )

                # Continuing the stream completes the gen-0 record.
                completed = resume(dev, 'd0', 5, b'z\n')
                self.assertEqual(completed, {
                    'records': [{'generation': 0, 'record': '78797a'}],
                    'archive_ids': [2],
                    'next_offset': 7,
                })

                # Replaying an older request (no longer the most recent one)
                # is an offset conflict, not the historical reply.
                self.assertEqual(
                    resume(dev, 'd0', 3, b'xy'),
                    {'error': 'offset mismatch', 'next_offset': 7},
                )
                dev.close()

    def test_invalid_parameters_consume_nothing(self):
        with tempfile.TemporaryDirectory() as archive_dir:
            with Service(archive_dir=archive_dir) as service:
                dev = connect(service.device_address)
                base = {'op': 'resume_feed'}

                def raw(**fields):
                    send_line(dev, {**base, **fields})
                    return read_json(dev)

                self.assertIn('error', raw(device='d9', offset=0,
                                           data=b'x'.hex()))
                self.assertIn('error', raw(device=0, offset=0,
                                           data=b'x'.hex()))
                self.assertIn('error', raw(device='d0', offset=-1,
                                           data=b'x'.hex()))
                self.assertIn('error', raw(device='d0', offset=True,
                                           data=b'x'.hex()))
                self.assertIn('error', raw(device='d0',
                                           offset=2 ** 63,
                                           data=b'x'.hex()))
                self.assertIn('error', raw(device='d0', offset=0, data='zz'))
                self.assertIn('error', raw(device='d0', offset=0, data=''))
                self.assertIn('error', raw(device='d0', offset=0, data=123))

                # Nothing was consumed: offset 0 still starts the stream.
                ok = resume(dev, 'd0', 0, b'ok\n')
                self.assertEqual(ok['next_offset'], 3)
                self.assertEqual(ok['archive_ids'], [1])
                dev.close()

    def test_devices_are_independent_and_connection_agnostic(self):
        with tempfile.TemporaryDirectory() as archive_dir:
            with Service(archive_dir=archive_dir) as service:
                first = connect(service.device_address)
                self.assertEqual(
                    resume(first, 'd0', 0, b'from-first')['next_offset'], 10,
                )
                first.close()

                # A brand new connection continues the same logical device.
                second = connect(service.device_address)
                reply = resume(second, 'd0', 10, b'-conn\n')
                self.assertEqual(reply['archive_ids'], [1])
                self.assertEqual(reply['next_offset'], 16)

                # Another fixed device has its own independent position.
                other = resume(second, 'd1', 0, b'd1-stream\n')
                self.assertEqual(other['archive_ids'], [2])
                self.assertEqual(other['next_offset'], 10)
                second.close()

    def test_oversized_discard_bytes_count_toward_offset(self):
        with tempfile.TemporaryDirectory() as archive_dir:
            with Service(archive_dir=archive_dir) as service:
                dev = connect(service.device_address)
                oversized = resume(dev, 'd1', 0, b'Q' * 1025)
                self.assertEqual(oversized['records'], [
                    {'generation': 0, 'error': 'oversized record'},
                ])
                self.assertEqual(oversized['archive_ids'], [])
                self.assertEqual(oversized['next_offset'], 1025)

                # Still discarding: bytes are swallowed but keep counting.
                more = resume(dev, 'd1', 1025, b'garbage')
                self.assertEqual(more['records'], [])
                self.assertEqual(more['next_offset'], 1032)

                # The bound generation's own LF ends the discard.
                end = resume(dev, 'd1', 1032, b'\nrest\n')
                self.assertEqual(end['records'], [
                    {'generation': 0, 'record': '72657374'},
                ])
                self.assertEqual(end['archive_ids'], [1])
                self.assertEqual(end['next_offset'], 1038)
                dev.close()

    def test_safe_reload_waits_for_record_boundaries(self):
        with tempfile.TemporaryDirectory() as archive_dir:
            with Service(archive_dir=archive_dir) as service:
                dev = connect(service.device_address)
                mgmt = connect(service.management_address)

                # d0 sits inside a half record.
                resume(dev, 'd0', 0, b'half')
                # d1 enters an oversized discard.
                resume(dev, 'd1', 0, b'Z' * 1025)

                blocked = safe_reload(mgmt, 0, 0)
                self.assertEqual(blocked, {
                    'error': 'unfinished devices',
                    'devices': ['d0', 'd1'],
                })

                # The rejected safe_reload does not move the generation: a
                # repeated call with the same expected generation is valid.
                stale = safe_reload(mgmt, 1, 0)
                self.assertEqual(stale['error'], 'stale framing generation')

                # Ordinary feed half records do not count: only resume
                # devices block safe_reload.
                feed(dev, b'connection-local-half')

                # Bring d0 to a boundary first.
                resume(dev, 'd0', 4, b'\n')
                blocked = safe_reload(mgmt, 0, 0)
                self.assertEqual(blocked, {
                    'error': 'unfinished devices', 'devices': ['d1'],
                })

                # Ending the d1 discard unblocks the generation change; new
                # records afterwards bind the new generation/delimiter.
                resume(dev, 'd1', 1025, b'\n')
                self.assertEqual(
                    safe_reload(mgmt, 0, 0),
                    {'generation': 1, 'delimiter': 0},
                )
                new_record = resume(dev, 'd2', 0, b'nul\x00')
                self.assertEqual(new_record['records'], [
                    {'generation': 1, 'record': '6e756c'},
                ])
                # An LF is now ordinary payload in generation 1.
                self.assertEqual(
                    resume(dev, 'd2', 4, b'a\nb\x00')['records'],
                    [{'generation': 1, 'record': '610a62'}],
                )
                dev.close()
                mgmt.close()

    def test_safe_reload_validation(self):
        with tempfile.TemporaryDirectory() as archive_dir:
            with Service(archive_dir=archive_dir) as service:
                mgmt = connect(service.management_address)
                self.assertEqual(
                    safe_reload(mgmt, 0, 99)['error'],
                    'expected a generation and delimiter 0, 10 or 30',
                )
                self.assertEqual(
                    safe_reload(mgmt, 'x', 0)['error'],
                    'expected a generation and delimiter 0, 10 or 30',
                )
                self.assertEqual(
                    safe_reload(mgmt, 0, 0),
                    {'generation': 1, 'delimiter': 0},
                )
                mgmt.close()


class ResumeDurabilityTests(unittest.TestCase):
    def _start_service(self, archive_dir, port=7900, mgmt_port=7901):
        proc = subprocess.Popen(
            [sys.executable, '-I',
             os.path.join(HERE, 'handoff.py'),
             '--archive-dir', archive_dir,
             '--port', str(port), '--management-port', str(mgmt_port)],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
        deadline = time.time() + 10
        while time.time() < deadline:
            try:
                socket.create_connection(('127.0.0.1', port), timeout=.5).close()
                break
            except OSError:
                time.sleep(.1)
        else:
            proc.kill()
            self.fail('service did not start')
        return proc

    def _kill_group(self, proc):
        os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        proc.wait()

    def test_state_and_replay_survive_forced_exit(self):
        with tempfile.TemporaryDirectory() as archive_dir:
            proc = self._start_service(archive_dir)
            try:
                dev = connect(('127.0.0.1', 7900))
                resume(dev, 'd0', 0, b'abc\n')
                half_reply = resume(dev, 'd0', 4, b'half')
                resume(dev, 'd1', 0, b'X' * 1025)
                reload_op(dev, 0, 0)
                dev.close()
            finally:
                self._kill_group(proc)

            proc = self._start_service(archive_dir)
            try:
                dev = connect(('127.0.0.1', 7900))
                mgmt = connect(('127.0.0.1', 7901))

                # Both unfinished devices still block safe_reload.
                self.assertEqual(
                    safe_reload(mgmt, 1, 0),
                    {'error': 'unfinished devices',
                     'devices': ['d0', 'd1']},
                )

                # The last acknowledged request replays field for field.
                self.assertEqual(resume(dev, 'd0', 4, b'half'), half_reply)

                completed = resume(dev, 'd0', 8, b'\n')
                self.assertEqual(completed['archive_ids'], [2])
                new_reply = resume(dev, 'd0', 9, b'new\x00')
                self.assertEqual(new_reply['archive_ids'], [3])

                # Slide the window past d0's records using ordinary feeds on
                # a separate connection, then force another exit.
                feeder = connect(('127.0.0.1', 7900))
                record = b'W' * 1024 + b'\n'
                for _ in range(520):
                    feed(feeder, record)
                feeder.close()
                mgmt.close()
                dev.close()
            finally:
                self._kill_group(proc)

            # Reopen: even though ids 1..3 left the window, the exact last
            # successful resume request still returns its original reply,
            # and numbering continues consecutively afterwards.
            proc = self._start_service(archive_dir)
            try:
                dev = connect(('127.0.0.1', 7900))
                self.assertEqual(resume(dev, 'd0', 9, b'new\x00'), new_reply)

                following = resume(dev, 'd0', 13, b'more\x00')
                self.assertEqual(following['next_offset'], 18)
                expected_next_id = following['archive_ids'][0]
                dev.close()
            finally:
                self._kill_group(proc)

            store = ArchiveStore(archive_dir)
            try:
                self.assertEqual(store.next_id, expected_next_id + 1)
            finally:
                store.close()

    def test_quiescent_directory_stays_under_budget(self):
        with tempfile.TemporaryDirectory() as archive_dir:
            with Service(archive_dir=archive_dir) as service:
                dev = connect(service.device_address)
                # Drive enough resume traffic to trigger journal compaction.
                offset = 0
                for i in range(400):
                    reply = resume(dev, 'd3', offset, b'R' * 1024 + b'\n')
                    offset = reply['next_offset']
                # Keep one half record and one discard durable as well.
                resume(dev, 'd0', 0, b'partial')
                resume(dev, 'd1', 0, b'D' * 1025)
                dev.close()
            self.assertLessEqual(
                directory_size(archive_dir), int(1.75 * 1024 * 1024)
            )

    def test_concurrent_requests_serialize_per_device(self):
        with tempfile.TemporaryDirectory() as archive_dir:
            with Service(archive_dir=archive_dir) as service:
                errors = []
                replies = []

                def worker():
                    try:
                        sock = connect(service.device_address)
                        try:
                            for i in range(20):
                                reply = resume(sock, 'd2', i * 2, b'ab')
                                replies.append(reply)
                        finally:
                            sock.close()
                    except Exception as error:  # pragma: no cover
                        errors.append(error)

                threads = [threading.Thread(target=worker) for _ in range(4)]
                for thread in threads:
                    thread.start()
                for thread in threads:
                    thread.join()
                self.assertFalse(errors)

                # The 80 interleaved requests must be explainable as one
                # serial stream.  A request at the current position advances
                # it; another thread resending that exact (offset, bytes)
                # pair afterwards is an exact replay and succeeds field for
                # field without advancing anything.  Hence every success
                # points at one of the 20 serial positions 2..40.
                accepted = [r for r in replies if 'error' not in r]
                success_offsets = sorted({r['next_offset'] for r in accepted})
                self.assertEqual(success_offsets, list(range(2, 41, 2)))
                for position in success_offsets:
                    same = [r for r in accepted
                            if r['next_offset'] == position]
                    # Exact replays return the identical reply object shape.
                    self.assertTrue(all(r == same[0] for r in same))
                for reply in accepted:
                    self.assertEqual(reply['records'], [])
                    self.assertEqual(reply['archive_ids'], [])
                for reply in replies:
                    if 'error' in reply:
                        self.assertEqual(reply['error'], 'offset mismatch')
                        self.assertIn(reply['next_offset'], range(2, 41, 2))


class WriteAmplificationTests(unittest.TestCase):
    @staticmethod
    def _group_pids(process_group):
        pids = []
        for name in os.listdir('/proc'):
            if not name.isdigit():
                continue
            try:
                with open(f'/proc/{name}/stat') as stat_file:
                    fields = stat_file.read().split()
                if int(fields[4]) == process_group:
                    pids.append(int(name))
            except (FileNotFoundError, ProcessLookupError, ValueError):
                pass
        return pids

    def _group_wchar(self, process_group):
        total = 0
        for pid in self._group_pids(process_group):
            try:
                with open(f'/proc/{pid}/io') as io_file:
                    for line in io_file:
                        if line.startswith('wchar'):
                            total += int(line.split()[1])
            except (FileNotFoundError, ProcessLookupError):
                pass
        return total
    def test_full_window_resume_writes_within_eight_mebibytes(self):
        with tempfile.TemporaryDirectory() as archive_dir:
            proc = subprocess.Popen(
                [sys.executable, '-I',
                 os.path.join(HERE, 'handoff.py'),
                 '--archive-dir', archive_dir,
                 '--port', '7950', '--management-port', '7951'],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
            group = os.getpgid(proc.pid)
            deadline = time.time() + 10
            while time.time() < deadline:
                try:
                    socket.create_connection(('127.0.0.1', 7950),
                                             timeout=.5).close()
                    break
                except OSError:
                    time.sleep(.1)
            try:
                dev = connect(('127.0.0.1', 7950))
                full_record = b'A' * 1024 + b'\n'
                for i in range(512):
                    reply = feed(dev, full_record)
                    self.assertEqual(reply['archive_ids'], [i + 1])
                time.sleep(.3)

                before = self._group_wchar(group)
                offset = 0
                for _ in range(128):
                    reply = resume(dev, 'd2', offset, b'B' * 1024 + b'\n')
                    self.assertEqual(len(reply['archive_ids']), 1)
                    offset = reply['next_offset']
                delta = self._group_wchar(group) - before
                self.assertLessEqual(delta, 8 * 1024 * 1024)
                dev.close()
            finally:
                os.killpg(group, signal.SIGTERM)
                proc.wait()


class JournalRecoveryTests(unittest.TestCase):
    def _journal_path(self, archive_dir):
        return os.path.join(archive_dir, 'archive.journal')

    def test_torn_journal_tail_is_truncated_on_startup(self):
        from archive import ArchiveStore
        with tempfile.TemporaryDirectory() as archive_dir:
            store = ArchiveStore(archive_dir)
            try:
                store.commit_resume_write(
                    name='d0',
                    records=[{'generation': 0, 'record': '616263'}],
                    next_offset=4,
                    active=None,
                    pending=b'',
                    discard=False,
                    last_offset=0,
                    last_data=b'abc\n',
                    reply_factory=lambda ids: {
                        'records': [
                            {'generation': 0, 'record': '616263'}],
                        'archive_ids': list(ids),
                        'next_offset': 4,
                    },
                )
            finally:
                store.close()

            good = b''
            with open(self._journal_path(archive_dir), 'rb') as journal_file:
                good = journal_file.read()
            # Append a partial entry that cannot contain a complete frame.
            with open(self._journal_path(archive_dir), 'ab') as journal:
                journal.write(b'\x00\x00\x00\x10\xff\xff')

            recovered = ArchiveStore(archive_dir)
            try:
                self.assertEqual(recovered.next_id, 2)
                self.assertEqual(recovered.resume['d0'].offset, 4)
                self.assertEqual(
                    recovered.resume['d0'].last_reply['archive_ids'], [1]
                )
            finally:
                recovered.close()

            # The torn bytes were removed from the on-disk journal.
            with open(self._journal_path(archive_dir), 'rb') as journal_file:
                healed = journal_file.read()
            self.assertEqual(len(healed), len(good))

    def test_stale_journal_is_reset_to_matching_snapshot(self):
        import struct
        from archive import ArchiveStore
        with tempfile.TemporaryDirectory() as archive_dir:
            state_path = os.path.join(archive_dir, 'archive.state')
            header_size = len(b'ARCJ0001') + 8
            store = ArchiveStore(archive_dir)
            try:
                index = 0
                # Drive writes until at least one compaction has happened and
                # the journal is back to its bare header, so the snapshot
                # fully covers every committed write.
                while not os.path.exists(state_path) \
                        or store._journal_bytes != header_size:
                    store.commit_resume_write(
                        name='d1',
                        records=[{'generation': 0,
                                  'record': ('5a' * 1024)}],
                        next_offset=(index + 1) * 1025,
                        active=None,
                        pending=b'',
                        discard=False,
                        last_offset=index * 1025,
                        last_data=b'Z' * 1024 + b'\n',
                        reply_factory=lambda ids, n=index: {
                            'records': [{'generation': 0,
                                         'record': ('5a' * 1024)}],
                            'archive_ids': list(ids),
                            'next_offset': (n + 1) * 1025,
                        },
                    )
                    index += 1
                    self.assertLess(index, 1000)
                snapshot_token = store.journal_token
                expected_next_id = store.next_id
                expected_offset = store.resume['d1'].offset
            finally:
                store.close()

            # Emulate a crash between snapshot replacement and journal reset:
            # the freshly created journal still carries the previous token.
            journal_path = self._journal_path(archive_dir)
            with open(journal_path, 'rb') as journal_file:
                journal = bytearray(journal_file.read())
            journal[8:16] = struct.pack('>Q', snapshot_token - 1)
            with open(journal_path, 'wb') as journal_file:
                journal_file.write(bytes(journal))

            recovered = ArchiveStore(archive_dir)
            try:
                # The stale journal is ignored and reset to the snapshot; all
                # snapshot state survives intact.
                self.assertEqual(recovered.journal_token, snapshot_token)
                self.assertEqual(recovered.next_id, expected_next_id)
                self.assertEqual(
                    recovered.resume['d1'].offset, expected_offset
                )
            finally:
                recovered.close()

            # The on-disk header was rewritten to the matching token.
            with open(journal_path, 'rb') as journal_file:
                rewritten = journal_file.read(16)
            self.assertEqual(
                struct.unpack('>Q', rewritten[8:16])[0], snapshot_token
            )


class OffsetBoundaryTests(unittest.TestCase):
    def test_end_position_range_is_enforced(self):
        # Exercise the ceiling arithmetic without allocating ~2^63 bytes.
        from archive import MAX_OFFSET
        from resume import ResumeManager

        class StubStore:
            def __init__(self, head):
                self._head = head
                self.commits = []

            def resume_states(self):
                from archive import RESUME_DEVICES, ResumeState
                return {name: ResumeState(offset=self._head)
                        for name in RESUME_DEVICES}

            @property
            def profile_snapshot(self):
                return 0, 10

            def commit_resume_write(self, **kwargs):
                self.commits.append(kwargs)
                return kwargs['reply_factory']([])

        # A device whose head is the last addressable offset: a one-byte
        # request ends exactly at 2^63 and is therefore acceptable, while a
        # two-byte request overruns and must be rejected.
        manager = ResumeManager(StubStore(MAX_OFFSET), 1024)
        accepted = manager.handle_request({
            'op': 'resume_feed', 'device': 'd0',
            'offset': MAX_OFFSET, 'data': b'X'.hex(),
        })
        self.assertEqual(accepted['next_offset'], MAX_OFFSET + 1)

        manager = ResumeManager(StubStore(MAX_OFFSET), 1024)
        overrun = manager.handle_request({
            'op': 'resume_feed', 'device': 'd0',
            'offset': MAX_OFFSET, 'data': b'YZ'.hex(),
        })
        self.assertEqual(overrun, {
            'error': 'offset mismatch', 'next_offset': MAX_OFFSET,
        })
        self.assertEqual(manager.store.commits, [])

    def test_offset_arguments_are_range_checked(self):
        with tempfile.TemporaryDirectory() as archive_dir:
            with Service(archive_dir=archive_dir) as service:
                dev = connect(service.device_address)
                max_offset = 2 ** 63 - 1
                # The offset field itself must be <= 2^63-1.
                send_line(dev, {
                    'op': 'resume_feed', 'device': 'd0',
                    'offset': max_offset + 1, 'data': b'X'.hex(),
                })
                reply = read_json(dev)
                self.assertIn('error', reply)
                self.assertNotIn('next_offset', reply)

                # Nothing was consumed.
                ok = resume(dev, 'd0', 0, b'X')
                self.assertEqual(ok['next_offset'], 1)

                # A jump to a high position is an offset conflict, not a
                # parameter error: positions are contiguous from zero.
                jump = resume(dev, 'd0', max_offset, b'X')
                self.assertEqual(jump, {
                    'error': 'offset mismatch', 'next_offset': 1,
                })
                dev.close()


if __name__ == '__main__':
    unittest.main()
