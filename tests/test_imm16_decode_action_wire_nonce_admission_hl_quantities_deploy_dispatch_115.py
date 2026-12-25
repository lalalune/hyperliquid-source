import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import action_wire_nonce_admission_115  # noqa: E402
import hl_quantities_deploy_dispatch_115  # noqa: E402

MODULES = (action_wire_nonce_admission_115, hl_quantities_deploy_dispatch_115)


def decode(module, code):
    data = bytes(code) + b"\x90" * 16
    return module.decode(lambda va, n: data[:n], 0x1000)


class Imm16DecodeTests(unittest.TestCase):
    def test_16bit_test_immediate_is_two_bytes(self):
        for module in MODULES:
            row = decode(module, [0x66, 0xF7, 0xC0, 0x34, 0x12])
            self.assertEqual((row.op, row.width, row.size, row.b), ("test", 2, 5, ("i", 0x1234)))
            row = decode(module, [0xF7, 0xC0, 0x34, 0x12, 0, 0])
            self.assertEqual((row.op, row.width, row.size, row.b), ("test", 4, 6, ("i", 0x1234)))

    def test_16bit_imul_immediate_is_two_bytes(self):
        for module in MODULES:
            row = decode(module, [0x66, 0x69, 0xC0, 0x34, 0x12])
            self.assertEqual((row.op, row.width, row.size, row.target), ("imul3", 2, 5, 0x1234))
            row = decode(module, [0x69, 0xC0, 0x34, 0x12, 0, 0])
            self.assertEqual((row.op, row.width, row.size, row.target), ("imul3", 4, 6, 0x1234))
            row = decode(module, [0x48, 0x69, 0xC0, 0xFF, 0xFF, 0xFF, 0xFF])
            self.assertEqual((row.op, row.width, row.size, row.target), ("imul3", 8, 7, -1))


if __name__ == "__main__":
    unittest.main()
