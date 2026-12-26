#!/usr/bin/env python3
"""CRC32 byte form with a 66 prefix in the hl-quantities tools (#115).

66 F2 0F38 F0 /r is still CRC32 r32, r/m8: the 66 prefix is ignored
for the byte form (it only selects the r/m16 source of the F1 form),
and with REX.W the destination is r64 holding the zero-extended
32-bit result. Both hl-quantities interpreters refused the 66 byte
form outright instead of decoding it.
"""
import importlib.util
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))


def load(name):
    spec = importlib.util.spec_from_file_location(
        name, ROOT / "tools" / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


MODULES = [load("hl_quantities_deploy_dispatch_115"),
           load("hl_quantities_ring_map_115")]
VA = 0x1000
SEED = 0x1122334412345678
# CRC32C of the single byte 0x41 seeded with 0x12345678, as executed
# on x86-64 hardware for both the plain and the 66-prefixed form.
EXPECTED = 0x4843A62B


def run(module, hexbytes, source=0x41):
    data = bytes.fromhex(hexbytes).ljust(16, b"\x90")
    row = module.decode(lambda va, n: data[:n], VA)
    machine = object.__new__(module.Machine)
    machine.regs = [0] * 16
    machine.regs[0] = SEED
    machine.regs[1] = source
    machine.cf = machine.zf = True
    machine.step(row)
    return row, machine


class Crc32Byte66(unittest.TestCase):
    def test_66_byte_form_decodes_and_steps_like_plain(self):
        for module in MODULES:
            for code in ("f20f38f0c1", "66f20f38f0c1", "f2660f38f0c1"):
                row, machine = run(module, code)
                self.assertEqual((row.op, row.width, row.cc),
                                 ("crc32", 4, 1))
                self.assertEqual(row.next, VA + len(bytes.fromhex(code)))
                self.assertEqual(machine.regs[0], EXPECTED)
                self.assertTrue(machine.cf and machine.zf)

    def test_66_rex_w_byte_form_zero_extends_into_r64(self):
        for module in MODULES:
            row, machine = run(module, "66f2480f38f0c1")
            self.assertEqual((row.op, row.width, row.cc), ("crc32", 8, 1))
            self.assertEqual(machine.regs[0], EXPECTED)

    def test_66_f1_form_still_reads_a_word_source(self):
        for module in MODULES:
            row, machine = run(module, "66f20f38f1c1", source=0x4241)
            self.assertEqual((row.op, row.width, row.cc), ("crc32", 4, 2))
            plain_row, plain = run(module, "f20f38f1c1", source=0x4241)
            self.assertEqual(plain_row.cc, 4)
            self.assertNotEqual(machine.regs[0], plain.regs[0])


if __name__ == "__main__":
    unittest.main()
