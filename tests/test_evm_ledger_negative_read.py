import pathlib
import sys
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent / "tools"))

import evm_amount_scale
import ledger_push_115

DATA = bytes(i % 256 for i in range(1024))


class NegativeReadTest(unittest.TestCase):
    def images(self):
        evm = evm_amount_scale.Image.__new__(evm_amount_scale.Image)
        evm.data = DATA
        evm.sec = {".text": (0x1000, 0, 1024)}
        ledger = ledger_push_115.Image.__new__(ledger_push_115.Image)
        ledger.data = DATA
        ledger.sec = {".text": (0x1000, 0, 1024, 1)}
        ledger.patches = {}
        return evm, ledger

    def test_negative_and_bool_refused(self):
        for image in self.images():
            with self.assertRaises(ValueError):
                image.read(0x1064, -924)
            with self.assertRaises(ValueError):
                image.read(-1, 1)
            with self.assertRaises(ValueError):
                image.read(0x1000, True)

    def test_non_negative_unchanged(self):
        for image in self.images():
            self.assertEqual(image.read(0x1000, 4), DATA[:4])
            self.assertEqual(image.read(0x1000, 0), b"")


if __name__ == "__main__":
    unittest.main()
