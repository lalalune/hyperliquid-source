import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "tools"))

import latency_projection_static
import error_str_select_static


class NegativeReadTest(unittest.TestCase):
    def test_negative_length_and_address_refused(self):
        for module in (latency_projection_static, error_str_select_static):
            with self.assertRaises(ValueError):
                module.read(b"x" * 64, 0x1000, -1)
            with self.assertRaises(ValueError):
                module.read(b"x" * 64, -1, 1)


if __name__ == "__main__":
    unittest.main()
