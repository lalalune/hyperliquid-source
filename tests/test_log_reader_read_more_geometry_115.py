import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import log_reader_read_more115 as m


class ReadMoreGeometryTests(unittest.TestCase):
    def test_ctor_geometry_refused(self):
        for kw in ({"buffer": 5}, {"buffer": "ab"},
                   {"buffer": b"x" * (m.K_BLOCK_SIZE + 1)},
                   {"eof": "false"}, {"read_error": 1},
                   {"end_of_buffer_offset": 1.5},
                   {"eof_offset": -1}, {"backing_store": True}):
            with self.assertRaises(ValueError, msg=kw):
                m.Reader(**kw)

    def test_mutated_geometry_refused_before_clear(self):
        r = m.Reader(buffer=b"old")
        r.end_of_buffer_offset = 1.5
        with self.assertRaises(ValueError):
            m.read_more(r, [0], [0], m.make_file_read([]),
                        m.make_report_drop())
        self.assertEqual(r.buffer, b"old")

    def test_out_param_slots_refused(self):
        r = m.Reader(buffer=b"xy", eof=True)
        with self.assertRaises(ValueError):
            m.read_more(r, 0, [0], m.make_file_read([]),
                        m.make_report_drop())
        self.assertEqual(r.buffer, b"xy")

    def test_read_result_geometry_refused(self):
        for result in [("false", b"ab", None), (True, 5, None),
                       (True, b"x" * (m.K_BLOCK_SIZE + 1), None),
                       (True, b"ab", "state")]:
            r = m.Reader()
            with self.assertRaises(ValueError, msg=result[0]):
                m.read_more(r, [0], [0],
                            lambda r, n, s, result=result: result,
                            m.make_report_drop())
            self.assertEqual(r.end_of_buffer_offset, 0)
            self.assertFalse(r.eof)

    def test_valid_paths_unchanged(self):
        r = m.Reader(end_of_buffer_offset=(1 << 64) - 1)
        ok, _ = m.read_more(
            r, [0], [0],
            m.make_file_read([{"ok": True, "bytes": "0011",
                               "state": None}]),
            m.make_report_drop())
        self.assertTrue(ok)
        self.assertEqual(r.end_of_buffer_offset, 1)
        r = m.Reader(buffer=b"xy", eof=True)
        drop, error = [0], [0]
        ok, _ = m.read_more(r, drop, error, m.make_file_read([]),
                            m.make_report_drop())
        self.assertFalse(ok)
        self.assertEqual((drop[0], error[0]), (2, m.K_BAD_HEADER))


if __name__ == "__main__":
    unittest.main()
