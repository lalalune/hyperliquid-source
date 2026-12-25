"""Regression test for 66h 16-bit immediate decoding on 0x81/0xC7/0xB8+r (#115)."""
import importlib.util
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
MODULES = ['evm_create_opcodes_115', 're21_tx_admission115']


def _load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / (name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestImm16OperandSizeDecode(unittest.TestCase):
    def test_66_81_c7_b8_decode_2_byte_immediates(self):
        for name in MODULES:
            mod = _load(name)
            with self.subTest(module=name):
                # 66 81 c0 34 12 = add ax, 0x1234 (5 bytes)
                f = mod.decode(bytes.fromhex("6681c03412") + b"\x90" * 8, 0x1000)
                self.assertEqual(f["len"], 5)
                self.assertEqual(f["imm"], 0x1234)
                # 66 81 f8 fe ff = cmp ax, -2 (signed imm16)
                f = mod.decode(bytes.fromhex("6681f8feff") + b"\x90" * 8, 0x1000)
                self.assertEqual(f["len"], 5)
                self.assertEqual(f["imm"], -2)
                # 66 c7 c0 78 56 = mov ax, 0x5678 (5 bytes)
                f = mod.decode(bytes.fromhex("66c7c07856") + b"\x90" * 8, 0x1000)
                self.assertEqual(f["len"], 5)
                self.assertEqual(f["imm"], 0x5678)
                # 66 b8 ef be = mov ax, 0xbeef (4 bytes)
                f = mod.decode(bytes.fromhex("66b8efbe") + b"\x90" * 8, 0x1000)
                self.assertEqual(f["len"], 4)
                self.assertEqual(f["imm"], 0xBEEF)
                # Control: 66 48 b8 ... REX.W overrides 0x66 (11 bytes)
                f = mod.decode(bytes.fromhex("6648b80102030405060708") + b"\x90" * 8, 0x1000)
                self.assertEqual(f["len"], 11)
                self.assertEqual(f["imm"], 0x0807060504030201)


if __name__ == "__main__":
    unittest.main()
