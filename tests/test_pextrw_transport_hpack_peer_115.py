#!/usr/bin/env python3
"""PEXTRW (66 0F C5) in the node #115 transport evaluators.

Intel SDM: PEXTRW r32/r64, xmm, imm8 zero-extends the 16-bit word
selected by imm8[2:0] of the source xmm into the destination GPR
(REX.W selects the 64-bit form; the r/m operand must be a register).
Both tools used to refuse the encoding ("undecodable opcode 0xf")
even though they decode and execute its mirror PINSRW (66 0F C4).
"""
import importlib.util
import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
for _name in ("elf_index", "fde_extents"):
    _m = types.ModuleType(_name)
    _m.sections = _m.eh_frame_records = None
    sys.modules.setdefault(_name, _m)


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


TOOLS = (load("transport_hpack_decode_115"), load("transport_peer_json_115"))
WORDS = [0x1111, 0x2222, 0x3333, 0x4444, 0x5555, 0x6666, 0x7777, 0x8888]
XMM1 = sum(word << (16 * i) for i, word in enumerate(WORDS))


def run(mod, hexcode, xmm=None):
    code = bytes.fromhex(hexcode) + b"\x90" * 16
    row = mod.decode(lambda va, n: code[:n], 0x1000)
    mach = mod.Machine.__new__(mod.Machine)
    mach.regs, mach.xmm = [0xDEAD000000000000] * 16, [0] * 16
    for index, value in (xmm or {1: XMM1}).items():
        mach.xmm[index] = value
    mach.cf = mach.zf = mach.sf = mach.of = mach.pf = False
    nxt = mach.step(row)
    return row, mach, nxt


class Pextrw(unittest.TestCase):
    def test_extracts_selected_word_zero_extended(self):
        for mod in TOOLS:
            for index, word in enumerate(WORDS):
                row, mach, nxt = run(mod, "660fc5c1%02x" % index)
                self.assertEqual((row.op, row.a, row.b, row.width, row.target),
                                 ("pextrw", ("r", 0), ("x", 1), 4, index))
                self.assertEqual(mach.regs[0], word)
                self.assertEqual(nxt, 0x1005)

    def test_imm8_high_bits_ignored(self):
        for mod in TOOLS:
            _, mach, _ = run(mod, "660fc5c1fb")  # imm8 0xFB -> word 3
            self.assertEqual(mach.regs[0], 0x4444)

    def test_rex_w_and_extended_registers(self):
        for mod in TOOLS:
            # 66 4d 0f c5 ca 07: pextrw $7, %xmm10, %r9
            row, mach, _ = run(mod, "664d0fc5ca07", xmm={10: XMM1})
            self.assertEqual((row.a, row.b, row.width), (("r", 9), ("x", 10), 8))
            self.assertEqual(mach.regs[9], 0x8888)

    def test_mmx_and_memory_forms_rejected(self):
        for mod in TOOLS:
            for hexcode in ("0fc5c103",      # no 66h: MMX form
                            "f2660fc5c103",  # F2 prefix
                            "f3660fc5c103",  # F3 prefix
                            "660fc50103"):   # memory r/m operand
                code = bytes.fromhex(hexcode) + b"\x90" * 16
                with self.assertRaises(mod.EvidenceError, msg=hexcode):
                    mod.decode(lambda va, n: code[:n], 0x1000)


if __name__ == "__main__":
    unittest.main()
