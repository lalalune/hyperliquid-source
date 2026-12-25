import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import evm_permit_routing115 as target  # noqa: E402


class DisplacementSignTests(unittest.TestCase):
    def read(self, code, call):
        saved = target.read_va
        target.read_va = lambda data, secs, va, size: code[va - 0x1000:va - 0x1000 + size]
        try:
            return call()
        finally:
            target.read_va = saved

    def test_indirect_offset(self):
        for text, want in (("ff50f8", -8), ("ff5080", -128), ("ff5018", 0x18), ("ff507f", 0x7f)):
            got = self.read(bytes.fromhex(text), lambda: target.indirect_offset(b"\0", [], 0x1000, b"\xff\x50"))
            self.assertEqual(got, want, text)

    def test_displacement(self):
        for text, opcode, width, want in (("488b83f8ffffff", "488b83", 4, -8), ("488b8310020000", "488b83", 4, 0x210),
                                          ("488b43f8", "488b43", 1, -8), ("488b4310", "488b43", 1, 0x10)):
            got = self.read(bytes.fromhex(text),
                            lambda: target.displacement(b"\0", [], 0x1000, bytes.fromhex(opcode), width))
            self.assertEqual(got, want, text)


if __name__ == "__main__":
    unittest.main()
