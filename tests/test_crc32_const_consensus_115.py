import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import consensus_block_batch_115  # noqa: E402
import const_name_flow_115  # noqa: E402

MODULES = (const_name_flow_115, consensus_block_batch_115)
RAX, RBX, R8, R9 = 0, 3, 8, 9


def decode(module, hex_bytes):
    data = bytes.fromhex(hex_bytes) + b"\x00" * 8
    return module.decode(lambda va, count: data[:count], 0)


def run(module, hex_bytes, regs):
    machine = module.Machine.__new__(module.Machine)
    machine.regs = [0] * 16
    for reg, value in regs.items():
        machine.regs[reg] = value
    machine.xmm = [0] * 16
    machine.cf = machine.of = machine.zf = True
    machine.sf = machine.pf = machine.af = True
    machine.step(decode(module, hex_bytes))
    return machine


class Crc32Tests(unittest.TestCase):
    def test_decode_source_widths_and_extended_registers(self):
        for module in MODULES:
            # crc32 eax, bl / bx / ebx / rbx (gcc+objdump encodings)
            for hex_bytes, size, width, cc in (
                    ("f20f38f0c3", 5, 4, 1), ("66f20f38f1c3", 6, 4, 2),
                    ("f20f38f1c3", 5, 4, 4), ("f2480f38f1c3", 6, 8, 8)):
                row = decode(module, hex_bytes)
                self.assertEqual((row.op, row.size, row.width, row.cc,
                                  row.a, row.b),
                                 ("crc32", size, width, cc,
                                  ("r", RAX), ("r", RBX)))
            row = decode(module, "f2450f38f0c1")  # crc32 r8d, r9b
            self.assertEqual((row.size, row.width, row.cc, row.a, row.b),
                             (6, 4, 1, ("r", R8), ("r", R9)))
            # 66 on the byte form, a missing F2, and a high-byte source
            # without REX are not valid CRC32 encodings here.
            for bad in ("66f20f38f0c3", "0f38f1c3", "f20f38f0c4"):
                with self.assertRaises(module.EvidenceError):
                    decode(module, bad)

    def test_execute_byte_and_word_sources_preserve_flags(self):
        for module in MODULES:
            machine = run(module, "f20f38f0c3",
                          {RAX: 0xDEADBEEF00000000, RBX: 0x01})
            self.assertEqual(machine.regs[RAX], 0xF26B8303)
            self.assertTrue(machine.cf and machine.of and machine.zf
                            and machine.sf and machine.pf and machine.af)
            machine = run(module, "66f20f38f1c3",
                          {RAX: 0x12345678, RBX: 0xFFFFCDAB})
            self.assertEqual(machine.regs[RAX], 0x04D720FD)

    def test_execute_dword_and_qword_sources(self):
        for module in MODULES:
            machine = run(module, "f20f38f1c3",
                          {RAX: 0xFFFFFFFF, RBX: 0x34333231})
            self.assertEqual(machine.regs[RAX], 0x09C50B11)
            machine = run(module, "f2480f38f1c3",
                          {RAX: 0xDEADBEEF00000000,
                           RBX: 0x0102030405060708})
            # 32-bit CRC result zero-extends into the r64 destination.
            self.assertEqual(machine.regs[RAX], 0xAAD1B096)
            self.assertTrue(machine.cf and machine.of and machine.zf)


if __name__ == "__main__":
    unittest.main()
