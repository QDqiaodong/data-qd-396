import unittest

from demo import client, feed, main, running


class FramingTests(unittest.TestCase):
    def test_live_boundary_and_oversized_recovery(self):
        main()

    def test_independent_partial_records_and_stale_reload(self):
        with running() as address, client(address) as old, client(address) as new:
            self.assertEqual(feed(old, b'x'), [])
            self.assertEqual(new('reload', expected=0, delimiter=30)['generation'], 1)
            self.assertIn('error', old('reload', expected=0, delimiter=0))
            self.assertEqual(feed(new, b'Y\x1e'), [{'generation': 1, 'record': '59'}])
            self.assertEqual(feed(old, b'z\nQ\x1e'), [{'generation': 0, 'record': '787a'},
                                                       {'generation': 1, 'record': '51'}])

    def test_discard_uses_original_delimiter(self):
        with running(limit=1) as address, client(address) as send:
            self.assertEqual(feed(send, b'XY'), [{'generation': 0, 'error': 'oversized record'}])
            send('reload', expected=0, delimiter=0)
            self.assertEqual(feed(send, b'\0\nX\0'), [{'generation': 1, 'record': '58'}])
