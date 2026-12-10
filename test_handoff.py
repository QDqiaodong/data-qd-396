import json
import socket
import time
import unittest

from handoff import Service


def connect(address):
    sock = socket.create_connection(address, timeout=5)
    sock.settimeout(5)
    return sock


def send_line(sock, obj):
    sock.sendall(json.dumps(obj).encode() + b'\n')


def read_json(sock):
    chunks = []
    while not chunks or not chunks[-1].endswith(b'\n'):
        chunks.append(sock.recv(65536))
        if not chunks[-1]:
            raise ConnectionError('closed')
    return json.loads(b''.join(chunks))


def feed_bytes(sock, data):
    send_line(sock, {'op': 'feed', 'data': data.hex()})
    return read_json(sock)['records']


def reload_framing(sock, expected, delimiter):
    send_line(sock, {'op': 'reload', 'expected': expected,
                     'delimiter': delimiter})
    return read_json(sock)


def pid_alive(pid):
    import os
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    return True


class HandoffTests(unittest.TestCase):
    def test_full_handoff_keeps_connections_and_partial_state(self):
        import os
        with Service(limit=8) as service:
            device_addr = service.device_address
            mgmt_addr = service.management_address
            service_pid = os.getpid()

            mgmt = connect(mgmt_addr)
            dev1 = connect(device_addr)
            dev2 = connect(device_addr)

            # First request completed on connection 1.
            self.assertEqual(feed_bytes(dev1, b'old'), [])

            # Another complete request (append X) whose reply is deliberately
            # left unread across the handover, plus the first half of the
            # next JSON request line.
            send_line(dev1, {'op': 'feed', 'data': b'X'.hex()})
            # The full request is split in two halves; the second half is
            # only sent after the worker handover below.
            tail_data = b'\x00\nnew\x00'
            half_line = json.dumps(
                {'op': 'feed', 'data': tail_data.hex()}).encode() + b'\n'
            cut = len(half_line) // 2
            dev1.sendall(half_line[:cut])

            # Connection 2 triggers an oversized record in generation 0 but
            # never sends the old (LF) delimiter that ends the discard.
            self.assertEqual(feed_bytes(dev2, b'123456789'),
                             [{'error': 'oversized record', 'generation': 0}])
            dev2.sendall(json.dumps({'op': 'feed',
                                     'data': b'garbage'.hex()}).encode()
                         + b'\n')
            discarded_reply = read_json(dev2)
            self.assertEqual(discarded_reply, {'records': []})

            # Stage a candidate, then kill it before switch.
            send_line(mgmt, {'op': 'stage'})
            info = read_json(mgmt)
            first_candidate = info['candidate_pid']
            self.assertIsNotNone(first_candidate)

            # The service/active PIDs are visible through workers.
            send_line(mgmt, {'op': 'workers'})
            workers = read_json(mgmt)
            self.assertEqual(workers['service_pid'], service_pid)
            self.assertEqual(workers['candidate_pid'], first_candidate)

            # A second stage while one is pending is refused.
            send_line(mgmt, {'op': 'stage'})
            self.assertEqual(read_json(mgmt), {'error': 'candidate pending'})

            import signal
            os.kill(first_candidate, signal.SIGKILL)
            deadline = time.time() + 5
            while pid_alive(first_candidate) and time.time() < deadline:
                time.sleep(0.02)
            self.assertFalse(pid_alive(first_candidate))

            send_line(mgmt, {'op': 'switch',
                             'candidate_pid': first_candidate})
            self.assertEqual(read_json(mgmt), {'error': 'candidate exited'})

            # After the rejected switch, the old generation keeps serving and
            # discard bytes are still swallowed (no second oversized error).
            send_line(dev2, {'op': 'feed', 'data': b'morejunk'.hex()})
            self.assertEqual(read_json(dev2), {'records': []})

            # Stage another candidate and switch delimiter LF -> NUL before
            # the actual switch.
            send_line(mgmt, {'op': 'stage'})
            info = read_json(mgmt)
            candidate_pid = info['candidate_pid']
            self.assertIsNotNone(candidate_pid)

            # The delimiter change is issued on the second connection so the
            # append-X reply on connection 1 stays genuinely unread across
            # the handover.  Reload is a global profile operation.
            self.assertEqual(reload_framing(dev2, expected=0, delimiter=0),
                             {'generation': 1, 'delimiter': 0})
            # Stale generation still rejected while the candidate waits.
            self.assertEqual(reload_framing(dev2, expected=0, delimiter=0)
                             ['error'], 'stale framing generation')

            old_active = service.pool.active.pid
            send_line(mgmt, {'op': 'switch',
                             'candidate_pid': candidate_pid})
            self.assertEqual(read_json(mgmt),
                             {'active_pid': candidate_pid})
            self.assertEqual(candidate_pid, service.pool.active.pid)
            deadline = time.time() + 5
            while pid_alive(old_active) and time.time() < deadline:
                time.sleep(0.02)
            self.assertFalse(pid_alive(old_active))

            # Service process and listeners remain up on the original fds.
            self.assertTrue(pid_alive(service_pid))
            send_line(mgmt, {'op': 'workers'})
            workers = read_json(mgmt)
            self.assertEqual(workers,
                             {'service_pid': service_pid,
                              'active_pid': candidate_pid,
                              'candidate_pid': None})

            # Connection 1: finish the half request line.  Its payload holds
            # a NUL (ends the gen-0 "oldX" record, including the NUL byte),
            # an LF (now just data in gen 1) and "new" followed by NUL.
            dev1.sendall(half_line[cut:])

            # Replies arrive in order on the original connection: the
            # append-X request (empty record list, unread since before the
            # handover), then the half request that straddled the handover.
            # The gen-0 record's delimiter is still LF, so the first NUL is
            # ordinary payload and the LF emits "oldX<NUL>" under gen 0;
            # "new"+NUL then forms the gen-1 record.
            self.assertEqual(read_json(dev1), {'records': []})
            handover = read_json(dev1)
            self.assertEqual(handover, {'records': [
                {'generation': 0, 'record': '6f6c645800'},
                {'generation': 1, 'record': '6e6577'},
            ]})

            # Connection 2: the gen-0 discard ends at its own LF; the NUL
            # before it is discarded too, then "OK" + NUL yields one gen-1
            # record and no second oversized error.
            self.assertEqual(feed_bytes(dev2, b'\x00\nOK\x00'),
                             [{'generation': 1, 'record': '4f4b'}])

            # Stale reload still reports the original generation conflict.
            self.assertEqual(reload_framing(dev1, expected=0, delimiter=0)
                             ['error'], 'stale framing generation')

            # Both connections keep ingesting new-generation records.
            self.assertEqual(feed_bytes(dev1, b'one\x00two\x00'),
                             [{'generation': 1, 'record': '6f6e65'},
                              {'generation': 1, 'record': '74776f'}])
            self.assertEqual(feed_bytes(dev2, b'three\x00'),
                             [{'generation': 1, 'record': '7468726565'}])

            mgmt.close()
            dev1.close()
            dev2.close()


class ManagementErrorTests(unittest.TestCase):
    def test_unknown_candidate_and_bad_requests(self):
        with Service() as service:
            mgmt = connect(service.management_address)
            send_line(mgmt, {'op': 'switch', 'candidate_pid': 999999})
            self.assertEqual(read_json(mgmt),
                             {'error': 'unknown candidate'})
            send_line(mgmt, {'op': 'frobnicate'})
            self.assertIn('error', read_json(mgmt))
            send_line(mgmt, {'op': 'stage'})
            info = read_json(mgmt)
            self.assertIn('candidate_pid', info)
            mgmt.close()


class SessionLifecycleTests(unittest.TestCase):
    def test_disconnected_session_is_dropped_not_resurrected(self):
        with Service(limit=8) as service:
            mgmt = connect(service.management_address)

            # A connection leaves a partial gen-0 record, then disconnects.
            dev = connect(service.device_address)
            feed_bytes(dev, b'leftover')
            dev.close()
            time.sleep(0.1)  # let the service thread run its finally block

            # A fresh connection must start with no inherited partial state.
            fresh = connect(service.device_address)
            self.assertEqual(feed_bytes(fresh, b'clean\n'),
                             [{'generation': 0, 'record': '636c65616e'}])
            fresh.close()
            time.sleep(0.1)

            # The worker snapshot should carry no sessions once all device
            # connections are gone.
            snapshot = service.pool.active.snapshot()
            self.assertEqual(snapshot['sessions'], {})
            mgmt.close()

    def test_switch_with_dead_candidate_clears_and_keeps_serving(self):
        with Service(limit=8) as service:
            mgmt = connect(service.management_address)
            dev = connect(service.device_address)

            send_line(mgmt, {'op': 'stage'})
            candidate = read_json(mgmt)['candidate_pid']
            import os
            import signal
            os.kill(candidate, signal.SIGKILL)
            deadline = time.time() + 5
            while pid_alive(candidate) and time.time() < deadline:
                time.sleep(0.02)

            send_line(mgmt, {'op': 'switch', 'candidate_pid': candidate})
            self.assertEqual(read_json(mgmt), {'error': 'candidate exited'})

            # Candidate cleared; a new one can be staged and switched to.
            send_line(mgmt, {'op': 'workers'})
            self.assertIsNone(read_json(mgmt)['candidate_pid'])

            # The active worker and the original connection keep serving.
            self.assertEqual(feed_bytes(dev, b'keep\n'),
                             [{'generation': 0, 'record': '6b656570'}])

            send_line(mgmt, {'op': 'stage'})
            candidate2 = read_json(mgmt)['candidate_pid']
            send_line(mgmt, {'op': 'switch', 'candidate_pid': candidate2})
            self.assertEqual(read_json(mgmt),
                             {'active_pid': candidate2})
            self.assertEqual(feed_bytes(dev, b'going\n'),
                             [{'generation': 0, 'record': '676f696e67'}])
            mgmt.close()
            dev.close()


if __name__ == '__main__':
    unittest.main()
