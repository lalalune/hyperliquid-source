#!/usr/bin/env python3
"""MOVLPD/MOVHPD (66 0F 12/13/16/17) and MOVHPS store (0F 17), node #115.

Intel SDM: MOVLPD loads/stores the low qword (load preserves bits
127:64), MOVHPD the high qword (load preserves bits 63:0); register
operands and F2/F3-prefixed forms are #UD. Both tools refused
66 0f 12 00 / 66 0f 16 00 / 66 0f 17 00 / 0f 17 00 as undecodable
even though they decode the no-prefix loads MOVLPS/MOVHPS/MOVHLPS/
MOVLHPS, and accepted the #UD F2/F3 0F 13 store and F2/F3 0F 16
forms as plain 8-byte moves.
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


TOOLS = (load("staking_snapshot_members115"),
         load("staking_validator_snapshot115"))
DST = 0x4444444433333333_2222222211111111
MEM = 0xBBBBBBBBAAAAAAAA


class FakeMemory:
    def __init__(self, data=b""):
        self.data = bytearray(data + b"\x00" * 64)

    def read(self, addr, count):
        return int.from_bytes(self.data[addr:addr + count], "little")

    def write(self, addr, count, value):
        self.data[addr:addr + count] = value.to_bytes(count, "little")

    def bytes_at(self, addr, count):
        return bytes(self.data[addr:addr + count])


def run(mod, hexcode, xmm=None, mem=b""):
    code = bytes.fromhex(hexcode) + b"\x90" * 16
    row = mod.decode(lambda va, n: code[:n], 0x1000)
    mach = mod.Machine.__new__(mod.Machine)
    mach.regs, mach.xmm = [0] * 16, [0] * 16
    mach.memory = FakeMemory(mem)
    for index, value in (xmm or {0: DST}).items():
        mach.xmm[index] = value
    mach.cf = mach.zf = mach.sf = mach.of = mach.pf = False
    nxt = mach.step(row)
    return row, mach, nxt


class MovlpdMovhpd(unittest.TestCase):
    def test_movlpd_load_preserves_high_qword(self):
        for mod in TOOLS:
            row, mach, nxt = run(mod, "660f1200",
                                 mem=MEM.to_bytes(8, "little"))
            self.assertEqual(row.op, "movlpd")
            self.assertEqual(mach.xmm[0],
                             0x4444444433333333_BBBBBBBBAAAAAAAA)
            self.assertEqual(nxt, 0x1004)

    def test_movhpd_load_preserves_low_qword(self):
        for mod in TOOLS:
            row, mach, nxt = run(mod, "660f1600",
                                 mem=MEM.to_bytes(8, "little"))
            self.assertEqual(row.op, "movhpd")
            self.assertEqual(mach.xmm[0],
                             0xBBBBBBBBAAAAAAAA_2222222211111111)
            self.assertEqual(nxt, 0x1004)

    def test_stores_write_low_and_high_qwords(self):
        for mod in TOOLS:
            row, mach, _ = run(mod, "660f1300")   # movlpd %xmm0,(%rax)
            self.assertEqual(row.op, "movlpd")
            self.assertEqual(mach.memory.read(0, 8),
                             0x2222222211111111)
            row, mach, _ = run(mod, "660f1700")   # movhpd %xmm0,(%rax)
            self.assertEqual(row.op, "movhpd")
            self.assertEqual(mach.memory.read(0, 8),
                             0x4444444433333333)
            row, mach, _ = run(mod, "0f1700")     # movhps %xmm0,(%rax)
            self.assertEqual(row.op, "movhps")
            self.assertEqual(mach.memory.read(0, 8),
                             0x4444444433333333)
            row, mach, _ = run(mod, "0f1300")     # movlps %xmm0,(%rax)
            self.assertEqual(row.op, "movlps")
            self.assertEqual(mach.memory.read(0, 8),
                             0x2222222211111111)

    def test_extended_register_and_ud_forms(self):
        for mod in TOOLS:
            # 66 44 0f 12 00: movlpd (%rax), %xmm9
            row, mach, _ = run(mod, "66440f1208", xmm={9: DST},
                               mem=MEM.to_bytes(8, "little"))
            self.assertEqual(row.a, ("x", 9))
            self.assertEqual(mach.xmm[9],
                             0x4444444433333333_BBBBBBBBAAAAAAAA)
            for hexcode in ("f20f1300", "f30f1300", "f20f1700",
                            "f30f16c1", "f20f16c1",
                            "660f12c1", "660f16c1",
                            "660f13c1", "660f17c1", "0f17c1"):
                code = bytes.fromhex(hexcode) + b"\x90" * 16
                with self.assertRaises(mod.EvidenceError, msg=hexcode):
                    mod.decode(lambda va, n: code[:n], 0x1000)


if __name__ == "__main__":
    unittest.main()
