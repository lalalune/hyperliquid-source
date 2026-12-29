import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import fragment_buffered_reader_try_read_more115 as m


def _reader(**kw):
    base = {"buffer": b"ab", "buffer_offset": 8, "eof_offset": 10,
            "eof": True}
    base.update(kw)
    return m.FragmentBufferedReader(**base)


class OffsetGeometryTests(unittest.TestCase):
    def test_eof_offset_past_block_refused_untouched(self):
        for eof_offset in (m.K_BLOCK_SIZE + 1, 40000):
            r = _reader(eof_offset=eof_offset)
            fr = m.make_file_reader(
                [{"bytes": "0011", "ok": True, "state": None}])
            with self.assertRaises(ValueError, msg=eof_offset):
                m.try_read_more(r, [0], [None], fr)
            self.assertTrue(r.eof)
            self.assertEqual(r.buffer, b"ab")
            self.assertEqual(r.eof_offset, eof_offset)

    def test_buffer_past_block_refused(self):
        with self.assertRaises(ValueError):
            _reader(buffer=b"x" * (m.K_BLOCK_SIZE + 1),
                    eof_offset=m.K_BLOCK_SIZE + 1)

    def test_mutated_geometry_refused(self):
        r = _reader()
        r.eof_offset = 40000.5
        with self.assertRaises(ValueError):
            m.try_read_more(r, [0], [None], m.make_file_reader([]))
        self.assertTrue(r.eof)
        r = _reader()
        r.eof = "false"
        with self.assertRaises(ValueError):
            m.try_read_more(r, [0], [None], m.make_file_reader([]))

    def test_end_offset_wraps_at_qword(self):
        r = m.FragmentBufferedReader(
            end_of_buffer_offset=(1 << 64) - 1)
        fr = m.make_file_reader(
            [{"bytes": "0011", "ok": True, "state": None}])
        ok, _ = m.try_read_more(r, [0], [None], fr)
        self.assertTrue(ok)
        self.assertEqual(r.end_of_buffer_offset, 1)

    def test_oversized_read_result_refused(self):
        r = _reader()
        with self.assertRaises(ValueError):
            m.try_read_more(
                r, [0], [None],
                lambda n, off: (b"x" * (n + 1), off, m.Status(0)))
        self.assertEqual(r.buffer, b"ab")

    def test_valid_refill_unchanged(self):
        r = _reader()
        fr = m.make_file_reader(
            [{"bytes": "0011", "ok": True, "state": None}])
        ok, _ = m.try_read_more(r, [0], [None], fr)
        self.assertTrue(ok)
        self.assertEqual(r.buffer, b"ab\x00\x11")
        self.assertEqual(r.eof_offset, 12)


if __name__ == "__main__":
    unittest.main()
