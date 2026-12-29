import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import sequential_file_reader_new_readahead115 as m


class ReadaheadGeometryTests(unittest.TestCase):
    def test_negative_alignment_no_wrapped_object(self):
        for alignment in (-4096, -1, True, 4096.0, 1 << 64):
            with self.assertRaises(ValueError, msg=alignment):
                m.FakeFSSequentialFile("f", alignment)

    def test_foreign_alignment_reread(self):
        class Foreign:
            ptr = "f"

            def get_required_buffer_alignment(self):
                return -4096

        with self.assertRaises(ValueError):
            m.new_readahead_sequential_file(Foreign(), 8192)

    def test_readahead_spellings_refused_before_move(self):
        for readahead in (-1, True, 8192.0, 1 << 64):
            f = m.FakeFSSequentialFile("f", 4096)
            with self.assertRaises(ValueError, msg=readahead):
                m.new_readahead_sequential_file(f, readahead)
            self.assertEqual(f.ptr, "f")
            self.assertEqual(f.calls, [])

    def test_roundup_align_up_geometry(self):
        self.assertEqual(m.roundup(8193, 4096), 12288)
        self.assertEqual(m.roundup(10, 3), 12)
        with self.assertRaises(ZeroDivisionError):
            m.roundup(10, 0)
        for args in [(100, -4096), (-1, 4096), (100, True),
                     (100, 4096.0), ((1 << 64) - 1, 4096)]:
            with self.assertRaises(ValueError, msg=args):
                m.roundup(*args)
        for args in [(0x100000000, -4096), (-1, 4096),
                     (0x100000000, True)]:
            with self.assertRaises(ValueError, msg=args):
                m.align_up(*args)

    def test_valid_wrap_and_move_unchanged(self):
        f = m.FakeFSSequentialFile("f", 4096)
        res = m.new_readahead_sequential_file(f, 8192)
        self.assertTrue(res["wrapped"])
        self.assertEqual(res["object"]["buffer_capacity_"], 8192)
        self.assertEqual(res["object"]["buffer_buf_size"], 12288)
        f = m.FakeFSSequentialFile("f", 4096)
        res = m.new_readahead_sequential_file(f, 4096)
        self.assertFalse(res["wrapped"])


if __name__ == "__main__":
    unittest.main()
