#!/usr/bin/env python3
"""MOVMSKPS 0F 50 and PEXTRW 66 0F C5 imm8 (#115).

gas_auction_price and hl_quantities_ring_map_115 already decode the
66-prefixed MOVMSKPD and PINSRW, but refused the no-prefix MOVMSKPS
(sign bits of the four dword lanes) and PEXTRW (extract one word
lane, imm8 & 7, zero-extended to r32) as undecodable.
"""
import importlib.util
import pathlib
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


MODULES = [load("gas_auction_price"), load("hl_quantities_ring_map_115")]
VA = 0x1000
XMM1 = int.from_bytes(struct.pack("<4I", 0x80000001, 0x7FFFFFFF,
                                  0xFFFFFFFF, 0x00000000), "little")


def run(module, code):
    insn = module.decode(lambda va, n: (code + b"\x90" * 16)[:n], VA)
    machine = module.Machine(None)
    machine.xmm[1] = XMM1
    machine.regs[1] = (1 << 64) - 1
    machine.step(insn)
    return insn, machine


class MovmskpsPextrwTest(unittest.TestCase):
    def test_movmskps_sign_bits(self):
        for module in MODULES:
            insn, machine = run(module, bytes([0x0F, 0x50, 0xC9]))
            self.assertEqual(insn.op, "movmskps")
            self.assertEqual(machine.regs[1], 0b0101)

    def test_pextrw_word_lanes_and_imm_mask(self):
        for module in MODULES:
            for imm, want in ((0, 0x0001), (3, 0x7FFF), (7, 0x0000), (0x0B, 0x7FFF)):
                insn, machine = run(module, bytes([0x66, 0x0F, 0xC5, 0xC9, imm]))
                self.assertEqual(insn.op, "pextrw")
                self.assertEqual(machine.regs[1], want)

    def test_movmskpd_control_and_refusals(self):
        for module in MODULES:
            insn, machine = run(module, bytes([0x66, 0x0F, 0x50, 0xC9]))
            self.assertEqual(insn.op, "movmskpd")
            self.assertEqual(machine.regs[1], 0)
            for code in (bytes([0x0F, 0x50, 0x08]),            # movmskps m128
                         bytes([0x66, 0x0F, 0xC5, 0x08, 0x00]),  # pextrw m64
                         bytes([0xF3, 0x0F, 0x50, 0xC9])):      # rep movmskps
                with self.assertRaises(module.EvidenceError):
                    module.decode(lambda va, n, c=code: (c + b"\x90" * 16)[:n], VA)


if __name__ == "__main__":
    unittest.main()
