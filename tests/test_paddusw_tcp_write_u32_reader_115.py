#!/usr/bin/env python3
"""PADDUSW (66 0F DD) in the tcp-write-progress / u32-reader #115 emulators.

Both tools evaluate concrete node #115 work on the shared
``evm_amount_scale`` Machine (tcp write-progress checks at 0x2b7af90 and
resume body 0x2b7b31a; u32-reader owners 0x2cd79c0, 0x5821150 and slow
path 0x5822490), whose dispatch table is built from ``i_<mnemonic>``
methods.  Neither tool defined ``i_paddusw`` -- and neither operand
decoder could even name an xmm register -- so the valid instruction
``66 0f dd c8`` (paddusw xmm1, xmm0) was refused as unmodelled.
PADDUSW adds the eight unsigned word lanes of the xmm/m128 source into
the destination saturating each lane at 0xFFFF, with no inter-lane
carry; a legacy SSE m128 operand must be 16-byte aligned, an unset
operand stays unmodelled, and EFLAGS are untouched.
"""
import pathlib
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import evm_amount_scale as engine  # noqa: E402
import tcp_write_progress115 as tcp  # noqa: E402
import u32_reader115_rust as u32  # noqa: E402

MACHINES = (tcp.WriteProgressMachine, u32.ReaderMachine)
ENTRY = 0x1000
DEST = int.from_bytes(struct.pack(
    "<8H", 0x0000, 0x0001, 0xFFFF, 0xFFFE, 0x8000, 0x1234, 0x7FFF, 0xABCD), "little")
SRC = int.from_bytes(struct.pack(
    "<8H", 0x0000, 0xFFFF, 0x0001, 0x0001, 0x8000, 0x1111, 0x0001, 0x5433), "little")
EXPECT = 0
for _lane in range(8):
    EXPECT |= min(0xFFFF, ((DEST >> (16 * _lane)) & 0xFFFF)
                  + ((SRC >> (16 * _lane)) & 0xFFFF)) << (16 * _lane)


class Image:
    def in_rodata(self, ea, size):
        return False

    def read(self, ea, size):
        raise AssertionError("no rodata in this test")


def run(cls, ops, xmm, mem_addr=None):
    rows = [(ENTRY, "paddusw", ops, ENTRY + 4)]
    machine = cls(rows, Image(), {})
    machine.xmm = list(xmm)
    machine.cf, machine.zf, machine.sf = True, False, True
    machine.of, machine.pf = False, True
    if mem_addr is not None:
        machine.setreg(0, mem_addr)
        machine.store(mem_addr, 16, SRC)
    machine.run(ENTRY, stop=(ENTRY + 4,))
    return machine


class PadduswTests(unittest.TestCase):
    def test_register_source_saturates_and_keeps_flags(self):
        # 66 0f dd c8: paddusw xmm1, xmm0; 1+0xFFFF and 0x8000+0x8000
        # saturate at 0xFFFF instead of wrapping, lane 7 wraps no carry.
        for cls in MACHINES:
            with self.subTest(machine=cls.__name__):
                xmm = [SRC, DEST] + [None] * 14
                machine = run(cls, (("x", 1), ("x", 0)), xmm)
                self.assertEqual(machine.xmm[1], EXPECT)
                self.assertEqual(machine.xmm[0], SRC)
                self.assertEqual(
                    (machine.cf, machine.zf, machine.sf,
                     machine.of, machine.pf),
                    (True, False, True, False, True))

    def test_aligned_memory_source(self):
        # 66 0f dd 08: paddusw xmm1, [rax] with rax 16-byte aligned in RAM.
        for cls in MACHINES:
            with self.subTest(machine=cls.__name__):
                xmm = [None, DEST] + [None] * 14
                addr = engine.RAM_BASE + 0x1000
                machine = run(cls, (("x", 1), ("m", 16, 0, None, 1, 0)),
                              xmm, mem_addr=addr)
                self.assertEqual(machine.xmm[1], EXPECT)

    def test_rex_destination_xmm9(self):
        # 66 44 0f dd c8: paddusw xmm9, xmm0 (decoder names xmm9 as ('x', 9)).
        for cls in MACHINES:
            with self.subTest(machine=cls.__name__):
                xmm = [SRC] + [None] * 8 + [DEST] + [None] * 6
                machine = run(cls, (("x", 9), ("x", 0)), xmm)
                self.assertEqual(machine.xmm[9], EXPECT)
                self.assertEqual(machine.xmm[0], SRC)

    def test_unaligned_memory_refused(self):
        for cls in MACHINES:
            with self.subTest(machine=cls.__name__):
                xmm = [None, DEST] + [None] * 14
                addr = engine.RAM_BASE + 0x1001
                with self.assertRaises(engine.Unmodelled):
                    run(cls, (("x", 1), ("m", 16, 0, None, 1, 0)),
                        xmm, mem_addr=addr)

    def test_unset_source_and_bad_shape_refused(self):
        for cls in MACHINES:
            with self.subTest(machine=cls.__name__):
                xmm = [None, DEST] + [None] * 14
                with self.assertRaises(engine.Unmodelled):
                    run(cls, (("x", 1), ("x", 0)), xmm)
                xmm = [SRC, DEST] + [None] * 14
                with self.assertRaises(engine.Unmodelled):
                    run(cls, (("r", 1, 8), ("x", 0)), xmm)


if __name__ == "__main__":
    unittest.main()
