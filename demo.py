import json
import socket
from contextlib import contextmanager
from threading import Thread

from framing import Server


@contextmanager
def running(limit=256):
    with Server(0, limit) as server:
        thread = Thread(target=server.serve_forever, kwargs={'poll_interval': .02})
        thread.start()
        try:
            yield server.server_address
        finally:
            server.shutdown()
            thread.join()


@contextmanager
def client(address):
    with socket.create_connection(address, timeout=3) as connection, connection.makefile('rwb') as stream:
        def send(op, **fields):
            stream.write(json.dumps({'op': op, **fields}).encode() + b'\n')
            stream.flush()
            return json.loads(stream.readline())
        yield send


def feed(send, data):
    return send('feed', data=data.hex())['records']


def main():
    with running(limit=8) as address, client(address) as send:
        assert feed(send, b'old') == []
        assert send('reload', expected=0, delimiter=0) == {'generation': 1, 'delimiter': 0}
        records = feed(send, b'\x00\nnew\x00')
        assert records == [{'generation': 0, 'record': '6f6c6400'}, {'generation': 1, 'record': '6e6577'}]
        assert feed(send, b'123456789') == [{'error': 'oversized record', 'generation': 1}]
        assert feed(send, b'skip\0OK\0') == [{'generation': 1, 'record': '4f4b'}]
        print('Original TCP session emitted old NUL payload at generation 0, new at 1, then recovered to OK')


if __name__ == '__main__':
    main()
