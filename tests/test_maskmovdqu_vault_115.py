#!/usr/bin/env python3
"""MASKMOVDQU (66 0F F7) in the node #115 vault evaluators.

Intel SDM: MASKMOVDQU xmm1, xmm2 stores byte i of xmm1 at DS:RDI+i
only when the sign bit of mask byte i in xmm2 is set; unselected
bytes are untouched.  Both tools used to refuse the encoding
("unsupported opcode 0xff7" / "undecodable opcode 0xf") even though
they model the neighbouring SSE2 integer ops (pmovmskb, pand).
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


MOVE = load("vault_move_115")
WRAP = load("vaults_transfer_wrappers_115")
DATA = int.from_bytes(bytes(range(0x10, 0x20)), "little")
MASK = int.from_bytes(bytes([0x80, 0x7F, 0xFF, 0x00] * 4), "little")
EXPECT = bytes(b if i % 2 == 0 else 0xEE for i, b in enumerate(range(0x10, 0x20)))


def run_move(hexcode, data=DATA, mask=MASK, dst=0x2000):
    code = bytes.fromhex(hexcode) + b"\x90" * 16
    form = MOVE.decode(code, 0x1000)
    mach = MOVE.Machine.__new__(MOVE.Machine)
    mach.image = types.SimpleNamespace(code=lambda va, n: code[:n])
    mach.override, mach.cache = {}, {}
    mach.regs, mach.xmm = [0] * 16, [0] * 16
    mach.regs[7] = dst
    mach.xmm[0], mach.xmm[1] = data, mask
    mach.zf = mach.sf = mach.cf = mach.pf = False
    mach.regions, mach.stubs, mach.words = [], {}, {}
    mach.steps, mach.writes, mach.stops = 0, set(), {}
    buf = mach.add_region(dst, 16, b"\xEE" * 16)
    nxt = mach.step(0x1000)
    return form, bytes(buf), nxt


def run_wrap(hexcode, data=DATA, mask=MASK, dst=0x2000):
    code = bytes.fromhex(hexcode) + b"\x90" * 16
    row = WRAP.decode(lambda va, n: code[:n], 0x1000)
    mach = WRAP.Machine.__new__(WRAP.Machine)
    mach.regs, mach.xmm = [0] * 16, [0] * 16
    mach.regs[WRAP.RDI] = dst
    mach.xmm[0], mach.xmm[1] = data, mask
    mach.cf = mach.zf = mach.sf = mach.of = mach.pf = False
    mem = bytearray(b"\xEE" * 16)
    mach.memory = types.SimpleNamespace(
        write=lambda at, n, v: mem.__setitem__(slice(at - dst, at - dst + n),
                                               v.to_bytes(n, "little")))
    mach.step(row)
    return row, bytes(mem)


class Maskmovdqu(unittest.TestCase):
    def test_masked_store_both_tools(self):
        form, got, nxt = run_move("660ff7c1")  # maskmovdqu xmm0, xmm1
        self.assertEqual((form["op"], form["len"], nxt), (0x0FF7, 4, 0x1004))
        self.assertEqual(got, EXPECT)
        row, got = run_wrap("660ff7c1")
        self.assertEqual((row.op, row.size), ("maskmovdqu", 4))
        self.assertEqual(got, EXPECT)

    def test_all_and_no_mask_bits(self):
        for run in (run_move, run_wrap):
            self.assertEqual(run("660ff7c1", mask=(1 << 128) - 1)[1],
                             bytes(range(0x10, 0x20)))
            self.assertEqual(run("660ff7c1", mask=0)[1], b"\xEE" * 16)
            # Sign bit alone decides: 0x80 selects, 0x7F does not.
            self.assertEqual(run("660ff7c1", mask=0x80)[1][:2], b"\x10\xEE")

    def test_rex_extended_mask_register(self):
        # 66 41 0f f7 c1: mask is xmm9 (REX.B), data xmm0.
        code = bytes.fromhex("66410ff7c1") + b"\x90" * 16
        form = MOVE.decode(code, 0x1000)
        self.assertEqual((form["len"], form["rm"]), (5, ("r", 9)))
        row = WRAP.decode(lambda va, n: code[:n], 0x1000)
        self.assertEqual((row.size, row.b), (5, ("x", 9)))

    def test_wrong_prefix_or_memory_operand_refused(self):
        # No 66 is MASKMOVQ (MMX), not modelled; F2/F3 forms and a
        # memory mask operand are #UD for MASKMOVDQU.
        for hexcode in ("0ff7c1", "f2660ff7c1", "f3660ff7c1", "660ff701"):
            with self.assertRaises(MOVE.ToolError, msg=hexcode):
                run_move(hexcode)
            with self.assertRaises(WRAP.EvidenceError, msg=hexcode):
                run_wrap(hexcode)


if __name__ == "__main__":
    unittest.main()
