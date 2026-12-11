"""Online worker handoff without dropping device TCP connections.

The long-lived service process owns the listening sockets and every device
connection.  Feed/reload computation runs in a worker child process.  A
candidate worker can be staged and then take over: the full framing state
(profile generation/delimiter and one Framer per device connection, including
half records and in-progress oversized discards) is transferred to the
candidate before the old worker exits.  Device sockets never move, so half
sent request lines, unread replies and partial records all survive the
handover.
"""

import argparse
import json
import os
import signal
import socket
import socketserver
import struct
import subprocess
import sys
import time
from threading import Lock, Thread

# Under -I the script directory is absent from sys.path; add it explicitly so
# the worker child can still import the sibling framing module.
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from framing import Framer, Profile  # noqa: E402
from archive import ArchiveError, ArchiveStore  # noqa: E402
from resume import ResumeManager  # noqa: E402


CONTROL_HELLO = b'H'
CONTROL_REQUEST = b'Q'
CONTROL_SNAPSHOT = b'S'
CONTROL_TRANSFER = b'T'
CONTROL_DROP = b'D'
CONTROL_SHUTDOWN = b'X'
CONTROL_PROFILE = b'P'
CONTROL_RESTORE = b'R'
RESULT_OK = b'K'

ENVELOPE_LIMIT = 4096


def recv_exact(sock, size):
    chunks = []
    remaining = size
    while remaining:
        chunk = sock.recv(remaining)
        if not chunk:
            raise ConnectionError('control stream closed')
        chunks.append(chunk)
        remaining -= len(chunk)
    return b''.join(chunks)


def write_frame(sock, payload):
    sock.sendall(struct.pack('>I', len(payload)) + payload)


def read_frame(sock):
    header = recv_exact(sock, 4)
    (length,) = struct.unpack('>I', header)
    return recv_exact(sock, length)


def handle_line(profile, framer, line, limit):
    """Mirror of framing.Connection.handle, usable inside a worker."""
    try:
        if len(line) > ENVELOPE_LIMIT or not line.endswith(b'\n'):
            return {'error': 'invalid envelope length'}, framer
        req = json.loads(line)
        if not isinstance(req, dict):
            raise ValueError('expected object')
        if req.get('op') == 'reload':
            return profile.reload(req.get('expected'), req.get('delimiter')), framer
        if req.get('op') == 'feed' and isinstance(req.get('data'), str):
            if framer is None:
                framer = Framer(profile, limit)
            return {'records': framer.feed(bytes.fromhex(req['data']))}, framer
        raise ValueError('expected feed or reload')
    except (ValueError, RecursionError) as error:
        return {'error': str(error)}, framer


def framer_state(framer):
    return {
        'active': list(framer.active) if framer.active is not None else None,
        'pending': framer.pending.hex(),
        'discard': framer.discard,
    }


def restore_framer(profile, state, limit):
    framer = Framer(profile, limit)
    framer.active = tuple(state['active']) if state['active'] is not None else None
    framer.pending = bytearray.fromhex(state['pending'])
    framer.discard = state['discard']
    return framer


# --------------------------------------------------------------------------- #
# Worker child process
# --------------------------------------------------------------------------- #

def worker_main(control_fd, limit):
    # The service process owns lifecycle: ignore terminal signals delivered
    # to the process group and exit only via the control channel or when it
    # closes.  This keeps a Ctrl-C from dumping a traceback in the worker.
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    signal.signal(signal.SIGTERM, signal.SIG_IGN)
    control = socket.socket(fileno=control_fd)
    profile = Profile()
    sessions = {}
    # Last-known-good framer per session, captured before each request.  A
    # rejected durable commit in the service restores one of these so a
    # retried feed replays against the pre-request framer state.
    rollback_points = {}
    write_frame(control, CONTROL_HELLO)
    init = read_frame(control)
    if init:
        _apply_snapshot(profile, sessions, json.loads(init), limit)
    write_frame(control, RESULT_OK)
    try:
        while True:
            frame = read_frame(control)
            tag, payload = frame[:1], frame[1:]
            if tag == CONTROL_REQUEST:
                (session_id,) = struct.unpack('>I', payload[:4])
                framer = sessions.get(session_id)
                # A feed mutates its framer; remember the good state first.
                if framer is not None:
                    rollback_points[session_id] = framer_state(framer)
                else:
                    rollback_points.pop(session_id, None)
                result, framer = handle_line(profile, framer, payload[4:], limit)
                if framer is not None:
                    sessions[session_id] = framer
                write_frame(control, RESULT_OK + json.dumps(result).encode())
            elif tag == CONTROL_SNAPSHOT:
                snapshot = {
                    'profile': list(profile.snapshot()),
                    'sessions': {str(sid): framer_state(framer)
                                 for sid, framer in sessions.items()},
                }
                write_frame(control, json.dumps(snapshot).encode())
            elif tag == CONTROL_TRANSFER:
                _apply_snapshot(profile, sessions, json.loads(payload), limit)
                rollback_points.clear()
                write_frame(control, RESULT_OK)
            elif tag == CONTROL_DROP:
                (session_id,) = struct.unpack('>I', payload)
                sessions.pop(session_id, None)
                rollback_points.pop(session_id, None)
                write_frame(control, RESULT_OK)
            elif tag == CONTROL_RESTORE:
                (session_id,) = struct.unpack('>I', payload)
                point = rollback_points.pop(session_id, None)
                if point is not None:
                    sessions[session_id] = restore_framer(profile, point, limit)
                write_frame(control, RESULT_OK)
            elif tag == CONTROL_PROFILE:
                generation, delimiter = struct.unpack('>IB', payload)
                profile.current = (generation, delimiter)
                write_frame(control, RESULT_OK)
            elif tag == CONTROL_SHUTDOWN:
                break
    except (ConnectionError, OSError):
        pass
    control.close()
    os._exit(0)


def _apply_snapshot(profile, sessions, snapshot, limit):
    generation, delimiter = snapshot['profile']
    profile.current = (generation, delimiter)
    sessions.clear()
    for key, state in snapshot.get('sessions', {}).items():
        sessions[int(key)] = restore_framer(profile, state, limit)


# --------------------------------------------------------------------------- #
# Worker handle owned by the service process
# --------------------------------------------------------------------------- #

class Worker:
    def __init__(self, limit, snapshot=None):
        self.limit = limit
        self._dead = False
        self.control, child_socket = socket.socketpair()
        self.process = subprocess.Popen(
            [sys.executable, '-I', os.path.abspath(__file__),
             '--worker', '--limit', str(limit),
             '--control-fd', str(child_socket.fileno())],
            pass_fds=(child_socket.fileno(),))
        child_socket.close()
        self.lock = Lock()
        try:
            if read_frame(self.control) != CONTROL_HELLO:
                raise RuntimeError('worker handshake failed')
            write_frame(self.control,
                        json.dumps(snapshot).encode() if snapshot else b'')
            if read_frame(self.control) != RESULT_OK:
                raise RuntimeError('worker initialisation failed')
        except BaseException:
            self.process.kill()
            self.process.wait()
            self.control.close()
            raise
        Thread(target=self._watch, daemon=True).start()

    @property
    def pid(self):
        return self.process.pid

    def _watch(self):
        self.process.wait()
        with self.lock:
            self._dead = True
        try:
            self.control.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass

    def is_alive(self):
        if self._dead:
            return False
        if self.process.poll() is not None:
            with self.lock:
                self._dead = True
            return False
        return True

    def _guard(self):
        if self._dead:
            raise ProcessLookupError('worker exited')

    def request(self, session_id, line):
        frame = CONTROL_REQUEST + struct.pack('>I', session_id) + line
        with self.lock:
            self._guard()
            try:
                write_frame(self.control, frame)
                response = read_frame(self.control)
            except OSError as error:
                self._dead = True
                raise ProcessLookupError('worker exited') from error
        return json.loads(response[1:].decode())

    def snapshot(self):
        with self.lock:
            self._guard()
            try:
                write_frame(self.control, CONTROL_SNAPSHOT)
                frame = read_frame(self.control)
            except OSError as error:
                self._dead = True
                raise ProcessLookupError('worker exited') from error
        return json.loads(frame.decode())

    def transfer(self, snapshot):
        with self.lock:
            self._guard()
            try:
                write_frame(self.control,
                            CONTROL_TRANSFER + json.dumps(snapshot).encode())
                ack = read_frame(self.control)
            except OSError as error:
                self._dead = True
                raise ProcessLookupError('worker exited') from error
        if ack != RESULT_OK:
            raise RuntimeError('worker rejected state transfer')

    def drop(self, session_id):
        frame = CONTROL_DROP + struct.pack('>I', session_id)
        with self.lock:
            if self._dead:
                return
            try:
                write_frame(self.control, frame)
                read_frame(self.control)
            except OSError:
                self._dead = True

    def restore_session(self, session_id):
        """Roll a session framer back to its last good state."""
        frame = CONTROL_RESTORE + struct.pack('>I', session_id)
        with self.lock:
            if self._dead:
                return
            try:
                write_frame(self.control, frame)
                read_frame(self.control)
            except OSError:
                self._dead = True

    def set_profile(self, generation, delimiter):
        frame = (CONTROL_PROFILE
                 + struct.pack('>IB', generation, delimiter))
        with self.lock:
            self._guard()
            try:
                write_frame(self.control, frame)
                ack = read_frame(self.control)
            except OSError as error:
                self._dead = True
                raise ProcessLookupError('worker exited') from error
        if ack != RESULT_OK:
            raise RuntimeError('worker rejected profile update')

    def close(self):
        with self.lock:
            already_dead = self._dead
            if not already_dead:
                try:
                    write_frame(self.control, CONTROL_SHUTDOWN)
                except OSError:
                    pass
        if not already_dead:
            try:
                self.process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait()
        with self.lock:
            self._dead = True
        try:
            self.control.close()
        except OSError:
            pass


# --------------------------------------------------------------------------- #
# Worker pool with staging / switching logic
# --------------------------------------------------------------------------- #

class WorkerPool:
    def __init__(self, limit, initial_snapshot=None):
        self.limit = limit
        self.lock = Lock()
        self.active = Worker(limit, initial_snapshot)
        self.candidate = None

    def workers_info(self):
        with self.lock:
            return {
                'service_pid': os.getpid(),
                'active_pid': self.active.pid,
                'candidate_pid': self.candidate.pid
                if self.candidate is not None and self.candidate.is_alive()
                else None,
            }

    def stage(self):
        with self.lock:
            if self.candidate is not None and self.candidate.is_alive():
                return {'error': 'candidate pending'}
            stale = self.candidate
            self.candidate = None
            try:
                snapshot = self.active.snapshot()
                candidate = Worker(self.limit, snapshot)
            except (ProcessLookupError, OSError, RuntimeError):
                if stale is not None:
                    stale.close()
                return {'error': 'worker unavailable'}
            if stale is not None:
                stale.close()
            self.candidate = candidate
            return {'candidate_pid': candidate.pid}

    def switch(self, candidate_pid):
        with self.lock:
            if self.candidate is None or self.candidate.pid != candidate_pid:
                return {'error': 'unknown candidate'}
            if not self.candidate.is_alive():
                dead = self.candidate
                self.candidate = None
                dead.close()
                return {'error': 'candidate exited'}
            try:
                snapshot = self.active.snapshot()
                self.candidate.transfer(snapshot)
            except (ProcessLookupError, OSError, RuntimeError):
                dead = self.candidate
                self.candidate = None
                dead.close()
                return {'error': 'candidate exited'}
            old = self.active
            new = self.candidate
            self.active = new
            self.candidate = None
        # The old worker must be genuinely gone before reporting success.
        old.close()
        return {'active_pid': new.pid}

    def dispatch(self, session_id, line):
        with self.lock:
            worker = self.active
        try:
            return worker.request(session_id, line)
        except ProcessLookupError:
            return {'error': 'worker unavailable'}

    def drop_session(self, session_id):
        with self.lock:
            worker = self.active
        worker.drop(session_id)

    def restore_session(self, session_id):
        with self.lock:
            worker = self.active
        worker.restore_session(session_id)

    def set_active_profile(self, generation, delimiter):
        with self.lock:
            worker = self.active
        worker.set_profile(generation, delimiter)

    def close_all(self):
        with self.lock:
            workers = [self.active]
            if self.candidate is not None:
                workers.append(self.candidate)
        for worker in workers:
            worker.close()


# --------------------------------------------------------------------------- #
# Service process listeners
# --------------------------------------------------------------------------- #

class _ThreadingServer(socketserver.ThreadingTCPServer):
    daemon_threads = True
    allow_reuse_address = True


class DeviceHandler(socketserver.StreamRequestHandler):
    def handle(self):
        server = self.server
        session_id = server.alloc_session_id()
        try:
            while True:
                line = self.rfile.readline(ENVELOPE_LIMIT + 1)
                if not line:
                    return
                if server.service is not None:
                    result = server.service.handle_device_request(
                        session_id, line
                    )
                else:
                    result = server.pool.dispatch(session_id, line)
                try:
                    self.wfile.write(json.dumps(result).encode() + b'\n')
                    self.wfile.flush()
                except (BrokenPipeError, ConnectionResetError):
                    return
                if result.get('error') == 'invalid envelope length':
                    return
        except (ConnectionResetError, BrokenPipeError):
            return
        finally:
            # Avoid leaking the per-connection framer inside the worker.
            server.pool.drop_session(session_id)


def parse_resume_line(line):
    """Return a resume_feed request dict when the line carries one.

    Envelope errors and every other op fall through to the worker so the
    historical connection-local protocol stays byte-for-byte unchanged.
    """
    if len(line) > ENVELOPE_LIMIT or not line.endswith(b'\n'):
        return None
    try:
        req = json.loads(line)
    except (ValueError, RecursionError):
        return None
    if not isinstance(req, dict) or req.get('op') != 'resume_feed':
        return None
    return req


class ManagementHandler(socketserver.StreamRequestHandler):
    def handle(self):
        try:
            while True:
                line = self.rfile.readline(ENVELOPE_LIMIT + 1)
                if not line:
                    return
                if len(line) > ENVELOPE_LIMIT or not line.endswith(b'\n'):
                    self.reply({'error': 'invalid envelope length'})
                    return
                try:
                    req = json.loads(line)
                    if not isinstance(req, dict):
                        raise ValueError('expected object')
                except (ValueError, RecursionError):
                    self.reply({'error': 'expected object'})
                    continue
                op = req.get('op')
                if op == 'workers':
                    result = self.server.pool.workers_info()
                elif op == 'stage':
                    result = self.server.pool.stage()
                elif op == 'switch' and type(req.get('candidate_pid')) is int:
                    result = self.server.pool.switch(req['candidate_pid'])
                elif op == 'safe_reload' and self.server.service is not None:
                    result = self.server.service.handle_safe_reload(
                        req.get('expected'), req.get('delimiter')
                    )
                elif self.server.archive is not None and op == 'read':
                    try:
                        result = self.server.archive.read_page(
                            req.get('reader'),
                            req.get('start'),
                            req.get('count'),
                        )
                    except ArchiveError as error:
                        result = {'error': str(error)}
                    except OSError:
                        result = {'error': 'archive write failed'}
                elif self.server.archive is not None and op == 'peek':
                    try:
                        result = self.server.archive.peek(
                            req.get('start'), req.get('count')
                        )
                    except ArchiveError as error:
                        result = {'error': str(error)}
                elif self.server.archive is not None and op == 'ack':
                    try:
                        result = self.server.archive.ack_page(
                            req.get('reader'), req.get('page')
                        )
                    except OSError:
                        result = {'error': 'archive write failed'}
                elif self.server.archive is not None and op == 'redact':
                    try:
                        result = self.server.archive.redact(req.get('ids'))
                    except OSError:
                        result = {'error': 'archive write failed'}
                elif self.server.archive is not None and op == 'repair_record':
                    try:
                        result = self.server.archive.repair_record(
                            req.get('id'), req.get('record')
                        )
                    except ArchiveError as error:
                        result = {'error': str(error)}
                    except OSError:
                        result = {'error': 'archive write failed'}
                elif self.server.archive is None:
                    # Keep the unarchived management protocol byte-for-byte
                    # compatible with the original implementation.
                    result = {'error': 'expected workers, stage or switch'}
                else:
                    result = {
                        'error': 'expected workers, stage, switch, safe_reload, '
                                 'read, peek, ack, redact or repair_record'
                    }
                self.reply(result)
        except (ConnectionResetError, BrokenPipeError):
            return

    def reply(self, message):
        self.wfile.write(json.dumps(message).encode() + b'\n')
        self.wfile.flush()


class DeviceServer(_ThreadingServer):
    def __init__(self, address, pool, service=None):
        super().__init__(address, DeviceHandler)
        self.pool = pool
        self.service = service
        self._session_lock = Lock()
        self._next_session = 1

    def alloc_session_id(self):
        with self._session_lock:
            session_id = self._next_session
            self._next_session += 1
            return session_id


class ManagementServer(_ThreadingServer):
    def __init__(self, address, pool, archive=None, service=None):
        super().__init__(address, ManagementHandler)
        self.pool = pool
        self.archive = archive
        self.service = service


class Service:
    """Long-lived service process holding both listeners and all sockets."""

    def __init__(self, device_port=0, management_port=0, limit=None,
                 archive_dir=None):
        # The standalone default remains the historical 256-byte record cap.
        # Archive mode's stated maximum is 1024 bytes unless --limit overrides it.
        if limit is None:
            limit = 1024 if archive_dir is not None else 256
        self.record_limit = limit
        self.archive = ArchiveStore(archive_dir) if archive_dir else None
        initial_snapshot = (
            self.archive.worker_initial_snapshot()
            if self.archive is not None else None
        )
        self.pool = WorkerPool(limit, initial_snapshot=initial_snapshot)
        # The fixed-device resume registry lives in the service process next
        # to its durable archive and is unaffected by worker handovers.
        self.resume = (
            ResumeManager(self.archive, limit)
            if self.archive is not None else None
        )
        self.device_request_lock = Lock()
        self.device_server = DeviceServer(
            ('127.0.0.1', device_port), self.pool, service=self
        )
        self.management_server = ManagementServer(
            ('127.0.0.1', management_port), self.pool,
            archive=self.archive, service=self,
        )
        self._threads = []

    def handle_device_request(self, session_id, line):
        # Keep worker framing and durable archive commitment in one ordered
        # critical section for each device request.  The worker itself already
        # serializes control requests; this additionally makes the archive
        # id/profile commit order match the order in which device operations
        # are accepted by the service.
        with self.device_request_lock:
            if self.resume is not None:
                resume_req = parse_resume_line(line)
                if resume_req is not None:
                    return self.resume.handle_request(resume_req)
            result = self.pool.dispatch(session_id, line)
            if self.archive is None:
                return result

            is_reload = (
                isinstance(result, dict)
                and 'error' not in result
                and 'records' not in result
                and type(result.get('generation')) is int
            )
            prior_profile = self.archive.profile_snapshot
            try:
                committed = self.archive.commit_device_result(result)
            except (ArchiveError, OSError, ValueError):
                # The durable commit rejected the whole request (e.g. a short
                # journal write followed by ENOSPC).  The store kept its
                # pre-request state; undo the in-worker framing change so the
                # identical request retries as a first attempt on this same
                # connection.
                if is_reload:
                    try:
                        self.pool.set_active_profile(*prior_profile)
                    except ProcessLookupError:
                        pass
                else:
                    self.pool.restore_session(session_id)
                return {'error': 'archive write failed'}
            if is_reload:
                # Mirror a durable profile change into the active worker so
                # connection-local feed framers see the same profile.
                try:
                    self.pool.set_active_profile(
                        committed['generation'], committed['delimiter']
                    )
                except ProcessLookupError:
                    return {'error': 'worker unavailable'}
            return committed

    def handle_safe_reload(self, expected, delimiter):
        with self.device_request_lock:
            try:
                result = self.resume.safe_reload(expected, delimiter)
            except ValueError as error:
                return {'error': str(error)}
            except (ArchiveError, OSError):
                return {'error': 'archive write failed'}
            if 'error' not in result:
                try:
                    self.pool.set_active_profile(
                        result['generation'], result['delimiter']
                    )
                except ProcessLookupError:
                    return {'error': 'worker unavailable'}
            return result

    @property
    def device_address(self):
        return self.device_server.server_address

    @property
    def management_address(self):
        return self.management_server.server_address

    def __enter__(self):
        for server in (self.device_server, self.management_server):
            thread = Thread(target=server.serve_forever,
                            kwargs={'poll_interval': .02}, daemon=True)
            thread.start()
            self._threads.append(thread)
        return self

    def __exit__(self, *exc):
        self.device_server.shutdown()
        self.management_server.shutdown()
        for thread in self._threads:
            thread.join()
        self.device_server.server_close()
        self.management_server.server_close()
        self.pool.close_all()
        if self.archive is not None:
            self.archive.close()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--port', type=int, default=7700)
    parser.add_argument('--management-port', type=int, default=7701)
    parser.add_argument(
        '--limit', type=int, default=None,
        help='maximum bytes accepted in one record (default 256, or 1024 with --archive-dir)',
    )
    parser.add_argument('--archive-dir', default=None,
                        help='enable the recoverable rolling archive in this directory')
    parser.add_argument('--worker', action='store_true')
    parser.add_argument('--control-fd', type=int)
    args = parser.parse_args()
    if args.worker:
        worker_main(args.control_fd, args.limit if args.limit is not None else 256)
        return
    record_limit = args.limit
    if record_limit is None:
        record_limit = 1024 if args.archive_dir else 256
    with Service(args.port, args.management_port, record_limit,
                  archive_dir=args.archive_dir):
        try:
            while True:
                time.sleep(3600)
        except KeyboardInterrupt:
            pass


if __name__ == '__main__':
    main()
