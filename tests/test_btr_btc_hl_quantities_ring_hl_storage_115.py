#!/usr/bin/env python3
"""BT/BTR/BTC register form (0F A3/B3/BB) in two #115 interpreters.

Both tools decoded BTS (0F AB) and the immediate bit-test group
(0F BA /4-/7), but BTR (0F B3) and BTC (0F BB) were undecodable and
BT (0F A3) was mislabelled "btr" -- its executor only set CF, so the
read happened to work while the clear/complement siblings were
missing entirely. CF takes the selected bit; BTR clears it, BTC
complements it, BT writes nothing. A register index is masked to
the operand width for a register destination, and is a signed bit
offset from the base address for a memory destination. Other flags
are untouched (OF/SF/ZF/AF/PF are undefined on hardware).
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


MODULES = [load("hl_quantities_ring_map_115"),
           load("hl_storage_owned_home_path_115")]
VA = 0x1000
HEAP = 0x600000000


def run(module, hexbytes, rax=0, rcx=0, rbx=HEAP, seed=()):
    data = bytes.fromhex(hexbytes).ljust(16, b"\x90")
    row = module.decode(lambda va, n: data[:n], VA)
    machine = object.__new__(module.Machine)
    machine.memory = module.Memory(None)
    machine.regs = [0] * 16
    machine.regs[0], machine.regs[1], machine.regs[3] = rax, rcx, rbx
    machine.cf = machine.zf = machine.sf = machine.of = machine.pf = True
    for off, value in seed:
        machine.memory.write(HEAP + off, 1, value)
    machine.step(row)
    return row, machine


class BtrBtcRegisterForm(unittest.TestCase):
    def test_btr_btc_bt_r64(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                # btr rax, rcx with bit 5 set: clears it, CF=1.
                row, m = run(module, "480fb3c8", rax=0xFF, rcx=5)
                self.assertEqual((row.op, row.width, row.size),
                                 ("btr", 8, 4))
                self.assertEqual((m.regs[0], m.cf), (0xDF, True))
                # btc rax, rcx: complements both ways, CF is the old bit.
                row, m = run(module, "480fbbc8", rax=0x00, rcx=5)
                self.assertEqual((row.op, m.regs[0], m.cf),
                                 ("btc", 0x20, False))
                row, m = run(module, "480fbbc8", rax=0x20, rcx=5)
                self.assertEqual((m.regs[0], m.cf), (0x00, True))
                # bt rax, rcx: no write; index 69 masks to bit 5.
                row, m = run(module, "480fa3c8", rax=0x20, rcx=69)
                self.assertEqual((row.op, m.regs[0], m.cf),
                                 ("bt", 0x20, True))
                self.assertTrue(m.zf and m.sf and m.of and m.pf)

    def test_btr_widths(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                # btr eax, ecx: 32-bit result zero-extends into rax.
                row, m = run(module, "0fb3c8",
                             rax=0x11223344556677A8, rcx=5)
                self.assertEqual((row.op, row.width), ("btr", 4))
                self.assertEqual((m.regs[0], m.cf), (0x55667788, True))
                # btr ax, cx: only the low word changes.
                row, m = run(module, "660fb3c8",
                             rax=0x11223344556677A8, rcx=5)
                self.assertEqual((row.op, row.width), ("btr", 2))
                self.assertEqual((m.regs[0], m.cf),
                                 (0x1122334455667788, True))
                # btc eax, ecx with index 37 masks to bit 5.
                row, m = run(module, "0fbbc8", rax=0xFF, rcx=37)
                self.assertEqual((m.regs[0], m.cf), (0xDF, True))

    def test_memory_signed_bit_offset(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                # btr [rbx], rcx index 13: byte 1, bit 5.
                row, m = run(module, "480fb30b", rcx=13,
                             seed=((0, 0x00), (1, 0xFF)))
                self.assertEqual(row.op, "btr")
                self.assertEqual(m.memory.read(HEAP, 2), 0xDF00)
                self.assertTrue(m.cf)
                # btc [rbx+1], rcx index -3: byte 0, bit 5.
                row, m = run(module, "480fbb0b", rcx=-3 & (1 << 64) - 1,
                             rbx=HEAP + 1, seed=((0, 0xFF), (1, 0x00)))
                self.assertEqual(row.op, "btc")
                self.assertEqual(m.memory.read(HEAP, 2), 0x00DF)
                self.assertTrue(m.cf)
                # bt [rbx], rcx index 13: reads only, CF=1.
                row, m = run(module, "480fa30b", rcx=13,
                             seed=((0, 0x00), (1, 0xFF)))
                self.assertEqual((row.op, m.memory.read(HEAP, 2), m.cf),
                                 ("bt", 0xFF00, True))

    def test_immediate_and_bts_controls(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                # bt rax, 5 (0F BA /4) still reads through the imm path.
                row, m = run(module, "480fbae005", rax=0x20)
                self.assertEqual((row.op, m.regs[0], m.cf),
                                 ("bt", 0x20, True))
                # bts rax, rcx (0F AB) unchanged.
                row, m = run(module, "480fabc8", rax=0x00, rcx=5)
                self.assertEqual((row.op, m.regs[0], m.cf),
                                 ("btsr", 0x20, False))


if __name__ == "__main__":
    unittest.main()
