import unittest

import importlib.util
from pathlib import Path
_p = Path(__file__).resolve().parents[1] / "tools" / "record_write_caller_115.py"
_s = importlib.util.spec_from_file_location("record_write_caller_115", _p)
m = importlib.util.module_from_spec(_s); _s.loader.exec_module(m)


class StrdupInto(unittest.TestCase):
    def test_bytes_truncate_at_nul(self):
        slot = [None]; m.strdup_into(slot, b"abc\x00def")
        self.assertEqual(slot[0], b"abc")

    def test_str_truncate_at_nul(self):
        slot = [None]; m.strdup_into(slot, "abc\x00def")
        self.assertEqual(slot[0], "abc")

    def test_plain_unchanged(self):
        slot = [None]; m.strdup_into(slot, b"plain")
        self.assertEqual(slot[0], b"plain")
        slot = [None]; m.strdup_into(slot, None)
        self.assertIsNone(slot[0])

if __name__ == "__main__":
    unittest.main()
