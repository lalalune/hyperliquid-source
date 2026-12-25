import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "tools"))

import re11_sstore_gas115
import re21_tx_admission115

DATA = bytes(i % 256 for i in range(1024))


class NegativeReadTest(unittest.TestCase):
    def test_negative_and_bool_refused(self):
        for module in (re11_sstore_gas115, re21_tx_admission115):
            image = module.Image.__new__(module.Image)
            image.data = DATA
            image.mapped = [(0x1000, 0, 1024, ".text")]
            with self.assertRaises(module.ToolError):
                image.read(0x1064, -924)
            with self.assertRaises(module.ToolError):
                image.read(-1, 1)
            with self.assertRaises(module.ToolError):
                image.read(0x1000, True)
            self.assertEqual(image.read(0x1000, 4), DATA[:4])
            self.assertEqual(image.read(0x1000, 0), b"")


if __name__ == "__main__":
    unittest.main()
