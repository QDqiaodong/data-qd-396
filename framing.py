"""Live delimiter changes at per-session record boundaries."""

import argparse
import json
import socketserver
from threading import Lock


class Profile:
    def __init__(self):
        self.current = (0, 10)
        self.lock = Lock()

    def snapshot(self):
        with self.lock:
            return self.current

    def reload(self, expected, delimiter):
        if type(expected) is not int or type(delimiter) is not int or delimiter not in (10, 0, 30):
            raise ValueError('expected a generation and delimiter 0, 10 or 30')
        with self.lock:
            generation, _ = self.current
            if generation != expected:
                raise ValueError('stale framing generation')
            self.current = (generation + 1, delimiter)
            return {'generation': generation + 1, 'delimiter': delimiter}


class Framer:
    def __init__(self, profile, limit=256):
        self.profile = profile
        self.limit = limit
        self.active = None
        self.pending = bytearray()
        self.discard = False

    def feed(self, data):
        output = []
        for octet in data:
            if self.active is None:
                self.active = self.profile.snapshot()
            generation, delimiter = self.active
            if octet == delimiter:
                if not self.discard:
                    output.append({'generation': generation, 'record': self.pending.hex()})
                self.pending.clear()
                self.discard = False
                self.active = None
            elif not self.discard:
                if len(self.pending) < self.limit:
                    self.pending.append(octet)
                else:
                    output.append({'generation': generation, 'error': 'oversized record'})
                    self.discard = True
                    self.pending.clear()
        return output


class Connection(socketserver.StreamRequestHandler):
    def handle(self):
        session = Framer(self.server.profile, self.server.limit)
        while line := self.rfile.readline(4097):
            if len(line) > 4096 or not line.endswith(b'\n'):
                self.reply({'error': 'invalid envelope length'})
                break
            try:
                req = json.loads(line)
                if not isinstance(req, dict):
                    raise ValueError('expected object')
                if req.get('op') == 'reload':
                    result = self.server.profile.reload(req.get('expected'), req.get('delimiter'))
                elif req.get('op') == 'feed' and isinstance(req.get('data'), str):
                    result = {'records': session.feed(bytes.fromhex(req['data']))}
                else:
                    raise ValueError('expected feed or reload')
            except (ValueError, RecursionError) as error:
                result = {'error': str(error)}
            self.reply(result)

    def reply(self, message):
        self.wfile.write(json.dumps(message).encode() + b'\n')


class Server(socketserver.ThreadingTCPServer):
    daemon_threads = True

    def __init__(self, port, limit=256):
        self.profile = Profile()
        self.limit = limit
        super().__init__(('127.0.0.1', port), Connection)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--port', type=int, default=7700)
    with Server(parser.parse_args().port) as server:
        server.serve_forever()
