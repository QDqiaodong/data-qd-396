import json
import os
import socket
import tempfile
import threading
import unittest

from archive import (
    MAX_PAGE_COUNT,
    WINDOW_SIZE,
    ArchiveStore,
)
from handoff import Service


def connect(address):
    sock = socket.create_connection(address, timeout=5)
    sock.settimeout(5)
    return sock


def send_line(sock, obj):
    sock.sendall(json.dumps(obj, separators=(',', ':')).encode() + b'\n')


def read_json(sock):
    chunks = []
    while True:
        chunk = sock.recv(65536)
        if not chunk:
            raise ConnectionError('connection closed')
        chunks.append(chunk)
        if chunks[-1].endswith(b'\n'):
            break
    return json.loads(b''.join(chunks))


def op(sock, **request):
    send_line(sock, request)
    return read_json(sock)


def feed(sock, data):
    return op(sock, op='feed', data=data.hex())


def reload(sock, expected, delimiter):
    return op(sock, op='reload', expected=expected, delimiter=delimiter)


def read_page(mgmt, reader, start, count):
    return op(mgmt, op='read', reader=reader, start=start, count=count)


def ack_page(mgmt, reader, page):
    return op(mgmt, op='ack', reader=reader, page=page)


def directory_size(path):
    total = 0
    for root, _dirs, files in os.walk(path):
        for name in files:
            full = os.path.join(root, name)
            total += os.path.getsize(full)
    return total


class ArchiveProtocolTests(unittest.TestCase):
    def test_boundary_window_overlapping_pages_ack_and_reopen(self):
        with tempfile.TemporaryDirectory() as archive_dir:
            expected = {}
            next_id = 1

            with Service(limit=1024, archive_dir=archive_dir) as service:
                mgmt = connect(service.management_address)
                dev = connect(service.device_address)

                # Fill exactly 512 LF-delimited records in request-sized
                # batches.  Every successful record gets one global id.
                for base in range(0, WINDOW_SIZE, 64):
                    payload = b''.join(
                        f'rec-{base + i:04d}'.encode() + b'\n'
                        for i in range(64)
                    )
                    response = feed(dev, payload)
                    self.assertEqual(len(response['records']), 64)
                    ids = response['archive_ids']
                    self.assertEqual(ids, list(range(next_id, next_id + 64)))
                    for item, record_id in zip(response['records'], ids):
                        self.assertEqual(item['generation'], 0)
                        expected[record_id] = (
                            0,
                            f'rec-{base + ids.index(record_id):04d}'.encode(),
                        )
                    next_id += 64

                self.assertEqual(next_id, 513)

                # A half record has no id and no archive id.
                partial = feed(dev, b'partial-old')
                self.assertEqual(partial['records'], [])
                self.assertEqual(partial['archive_ids'], [])

                # Change global delimiter while that connection's framer is
                # still bound to generation 0/LF.
                self.assertEqual(
                    reload(dev, expected=0, delimiter=0),
                    {'generation': 1, 'delimiter': 0},
                )

                # Completing the old partial emits generation 0 under LF.
                old_complete = feed(dev, b'\n')
                self.assertEqual(old_complete['archive_ids'], [513])
                self.assertEqual(old_complete['records'], [{
                    'generation': 0,
                    'record': b'partial-old'.hex(),
                }])
                expected[513] = (0, b'partial-old')
                next_id = 514

                # The following record uses the new generation and NUL.
                new_record = feed(dev, b'new-gen\x00')
                self.assertEqual(new_record['archive_ids'], [514])
                self.assertEqual(new_record['records'], [{
                    'generation': 1,
                    'record': b'new-gen'.hex(),
                }])
                expected[514] = (1, b'new-gen')
                next_id = 515

                # At latest id 514 the window first is 3.
                page_a = read_page(mgmt, 'a', 500, 64)
                self.assertIsNotNone(page_a['page'])
                self.assertEqual(
                    [item['id'] for item in page_a['records']],
                    list(range(500, 515)),
                )
                token_a = page_a['page']
                for item in page_a['records']:
                    generation, data = expected[item['id']]
                    self.assertEqual(item['generation'], generation)
                    self.assertEqual(bytes.fromhex(item['record']), data)

                page_b = read_page(mgmt, 'b', 507, 64)
                token_b = page_b['page']
                self.assertEqual(
                    [item['id'] for item in page_b['records']],
                    list(range(507, 515)),
                )
                for item in page_b['records']:
                    generation, data = expected[item['id']]
                    self.assertEqual(item['generation'], generation)
                    self.assertEqual(bytes.fromhex(item['record']), data)

                # Pending pages are immutable and ignore new start/count.
                repeat_a = read_page(mgmt, 'a', 1, 1)
                self.assertEqual(repeat_a, page_a)

                # Other reader's token cannot ack a.
                self.assertEqual(
                    ack_page(mgmt, 'a', token_b), {'error': 'unknown page'}
                )
                self.assertEqual(
                    ack_page(mgmt, 'a', 'not-a-token'),
                    {'error': 'unknown page'},
                )
                self.assertEqual(
                    read_page(mgmt, 'b', 1, 1)['page'], token_b
                )

                # Ack a only; b's overlapping page remains complete.
                self.assertEqual(ack_page(mgmt, 'a', token_a), {'acked': True})
                gap = read_page(mgmt, 'a', 1, 1)
                self.assertEqual(gap, {'error': 'archive gap', 'first': 3})

                repeat_b = read_page(mgmt, 'b', 1, 1)
                self.assertEqual(repeat_b, page_b)

                # A start beyond the latest id is an empty page, not a token.
                self.assertEqual(
                    read_page(mgmt, 'a', 9999, 10),
                    {'page': None, 'records': []},
                )

                # Invalid read arguments are rejected without changing pages.
                for bad in (
                    {'reader': 'c', 'start': 1, 'count': 1},
                    {'reader': 'a', 'start': 0, 'count': 1},
                    {'reader': 'a', 'start': 1.5, 'count': 1},
                    {'reader': 'a', 'start': 1, 'count': 0},
                    {'reader': 'a', 'start': 1, 'count': 257},
                ):
                    response = op(mgmt, op='read', **bad)
                    self.assertIn('error', response)

                self.assertEqual(ack_page(mgmt, 'b', token_b), {'acked': True})
                mgmt.close()
                dev.close()

            # Reopening the durable store recovers profile, numbering and the
            # pruned rolling window.
            store = ArchiveStore(archive_dir)
            try:
                self.assertEqual(store.next_id, 515)
                self.assertEqual(store.profile, (1, 0))
                self.assertEqual(set(store.records), set(range(3, 515)))
                self.assertEqual(store.pages, {})
                self.assertLessEqual(directory_size(archive_dir), 1_750_000)
            finally:
                store.close()

            # A new service using the same directory starts from the persisted
            # delimiter/generation and next id.
            with Service(limit=1024, archive_dir=archive_dir) as service:
                dev = connect(service.device_address)
                response = feed(dev, b'after-reopen\x00')
                self.assertEqual(response['archive_ids'], [515])
                self.assertEqual(response['records'], [{
                    'generation': 1,
                    'record': b'after-reopen'.hex(),
                }])
                dev.close()

    def test_unacked_page_survives_store_reopen_and_pins_old_records(self):
        with tempfile.TemporaryDirectory() as archive_dir:
            with Service(limit=1024, archive_dir=archive_dir) as service:
                mgmt = connect(service.management_address)
                dev = connect(service.device_address)
                feed(dev, b'one\ntwo\nthree\n')
                page = read_page(mgmt, 'a', 1, 2)
                self.assertEqual(page['records'][0]['id'], 1)
                self.assertEqual(page['records'][1]['id'], 2)
                token = page['page']
                mgmt.close()
                dev.close()

            store = ArchiveStore(archive_dir)
            try:
                self.assertEqual(store.pages['a'].token, token)
                self.assertEqual(store.pages['a'].record_ids, [1, 2])
                self.assertEqual(store.records[1].data, b'one')
            finally:
                store.close()

            with Service(limit=1024, archive_dir=archive_dir) as service:
                mgmt = connect(service.management_address)
                restored = read_page(mgmt, 'a', 999, 1)
                self.assertEqual(restored['page'], token)
                self.assertEqual(
                    [item['record'] for item in restored['records']],
                    [b'one'.hex(), b'two'.hex()],
                )
                mgmt.close()

    def test_worst_case_pinned_window_fits_budget(self):
        with tempfile.TemporaryDirectory() as archive_dir:
            store = ArchiveStore(archive_dir)
            try:
                max_record = b'Z' * 1024
                first_batch = [
                    {'generation': 0, 'record': max_record.hex()}
                    for _ in range(WINDOW_SIZE)
                ]
                result = store.commit_device_result({'records': first_batch})
                self.assertEqual(
                    result['archive_ids'], list(range(1, WINDOW_SIZE + 1))
                )

                page_a = store.read_page('a', 1, MAX_PAGE_COUNT)
                self.assertEqual(
                    [item['id'] for item in page_a['records']],
                    list(range(1, MAX_PAGE_COUNT + 1)),
                )
                page_b = store.read_page('b', MAX_PAGE_COUNT + 1, MAX_PAGE_COUNT)
                self.assertEqual(
                    [item['id'] for item in page_b['records']],
                    list(range(MAX_PAGE_COUNT + 1, WINDOW_SIZE + 1)),
                )

                second_batch = [
                    {'generation': 1, 'record': max_record.hex()}
                    for _ in range(WINDOW_SIZE)
                ]
                store.commit_device_result({'records': second_batch})

                # Current window ids 513..1024 plus two pinned 256-id pages
                # covering 1..512: exactly 1024 retained max-size records.
                self.assertEqual(len(store.records), 1024)
                self.assertEqual(set(store.records), set(range(1, 1025)))
                self.assertLessEqual(
                    directory_size(archive_dir), int(1.75 * 1024 * 1024)
                )
            finally:
                store.close()

            reopened = ArchiveStore(archive_dir)
            try:
                self.assertEqual(len(reopened.records), 1024)
                self.assertEqual(len(reopened.pages['a'].record_ids), 256)
                self.assertEqual(len(reopened.pages['b'].record_ids), 256)
                self.assertLessEqual(
                    directory_size(archive_dir), int(1.75 * 1024 * 1024)
                )
            finally:
                reopened.close()

    def test_archive_mode_supports_1024_byte_record_and_oversized_error(self):
        with tempfile.TemporaryDirectory() as archive_dir:
            # Do not pass limit: archive mode's in-process default must allow
            # the specified 1024-byte maximum.
            with Service(archive_dir=archive_dir) as service:
                dev = connect(service.device_address)
                exact = feed(dev, b'A' * 1024 + b'\n')
                self.assertEqual(exact['archive_ids'], [1])
                self.assertEqual(
                    exact['records'],
                    [{'generation': 0, 'record': (b'A' * 1024).hex()}],
                )

                oversized = feed(dev, b'B' * 1025 + b'\n')
                self.assertEqual(
                    oversized['records'],
                    [{'generation': 0, 'error': 'oversized record'}],
                )
                self.assertEqual(oversized['archive_ids'], [])

                recovered = feed(dev, b'ok\n')
                self.assertEqual(recovered['archive_ids'], [2])
                self.assertEqual(
                    recovered['records'],
                    [{'generation': 0, 'record': b'ok'.hex()}],
                )
                dev.close()

    def test_archive_continues_across_worker_handoff(self):
        with tempfile.TemporaryDirectory() as archive_dir:
            with Service(archive_dir=archive_dir) as service:
                mgmt = connect(service.management_address)
                dev = connect(service.device_address)
                self.assertEqual(feed(dev, b'before-switch\n')['archive_ids'], [1])

                stage = op(mgmt, op='stage')
                candidate_pid = stage['candidate_pid']
                self.assertIsNotNone(candidate_pid)
                self.assertEqual(
                    reload(dev, expected=0, delimiter=0),
                    {'generation': 1, 'delimiter': 0},
                )
                switched = op(mgmt, op='switch', candidate_pid=candidate_pid)
                self.assertEqual(switched, {'active_pid': candidate_pid})
                self.assertEqual(service.pool.active.pid, candidate_pid)

                response = feed(dev, b'after-switch\x00')
                self.assertEqual(response['archive_ids'], [2])
                self.assertEqual(response['records'], [{
                    'generation': 1,
                    'record': b'after-switch'.hex(),
                }])
                mgmt.close()
                dev.close()

            store = ArchiveStore(archive_dir)
            try:
                self.assertEqual(store.next_id, 3)
                self.assertEqual(store.profile, (1, 0))
                self.assertEqual(store.records[2].data, b'after-switch')
            finally:
                store.close()

    def test_concurrent_feeds_have_contiguous_batch_ids(self):
        with tempfile.TemporaryDirectory() as archive_dir:
            with Service(limit=1024, archive_dir=archive_dir) as service:
                results = []
                errors = []

                def worker(index):
                    try:
                        sock = connect(service.device_address)
                        try:
                            for batch in range(8):
                                payload = b''.join(
                                    f'c{index}-{batch}-{i}\n'.encode()
                                    for i in range(16)
                                )
                                response = feed(sock, payload)
                                results.append(response['archive_ids'])
                        finally:
                            sock.close()
                    except Exception as error:  # pragma: no cover - test failure
                        errors.append(error)

                threads = [threading.Thread(target=worker, args=(i,)) for i in range(2)]
                for thread in threads:
                    thread.start()
                for thread in threads:
                    thread.join()
                self.assertFalse(errors)

                all_ids = [rid for ids in results for rid in ids]
                self.assertEqual(sorted(all_ids), list(range(1, 257)))
                self.assertEqual(len(results), 16)
                for ids in results:
                    self.assertEqual(len(ids), 16)
                    self.assertEqual(ids, list(range(ids[0], ids[-1] + 1)))


if __name__ == '__main__':
    unittest.main()
