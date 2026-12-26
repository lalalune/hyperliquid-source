#!/usr/bin/env python3
"""UNPCKLPS/UNPCKLPD (0F 14 / 66 0F 14) in node #115 evaluators.

Intel SDM: UNPCKLPS interleaves the low two dwords of destination
and source; UNPCKLPD (66h) interleaves the low qwords. Both tools
refused 66 0f 14 c1 ("undecodable opcode 0xf") even though they
decode and execute the high counterparts UNPCKHPS/UNPCKHPD
(0F 15 / 66 0F 15), and misnamed bare 0F 14 as punpckldq while
also accepting the #UD F2/F3-prefixed forms.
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


TOOLS = (load("twap_slice_115"), load("vault_withdraw_gate_115"))
DST = 0x4444444433333333_2222222211111111
SRC = 0xDDDDDDDDCCCCCCCC_BBBBBBBBAAAAAAAA


class FakeMemory:
    def __init__(self, data):
        self.data = data

    def bytes_at(self, addr, count):
        return self.data[addr:addr + count]


def run(mod, hexcode, xmm=None, mem=b""):
    code = bytes.fromhex(hexcode) + b"\x90" * 16
    row = mod.decode(lambda va, n: code[:n], 0x1000)
    mach = mod.Machine.__new__(mod.Machine)
    mach.regs, mach.xmm = [0] * 16, [0] * 16
    mach.memory = FakeMemory(mem)
    for index, value in (xmm or {0: DST, 1: SRC}).items():
        mach.xmm[index] = value
    mach.cf = mach.zf = mach.sf = mach.of = mach.pf = False
    nxt = mach.step(row)
    return row, mach, nxt


class Unpcklp(unittest.TestCase):
    def test_unpcklpd_interleaves_low_qwords(self):
        for mod in TOOLS:
            row, mach, nxt = run(mod, "660f14c1")
            self.assertEqual((row.op, row.a, row.b, row.width),
                             ("unpcklpd", ("x", 0), ("x", 1), 16))
            self.assertEqual(mach.xmm[0],
                             0xBBBBBBBBAAAAAAAA_2222222211111111)
            self.assertEqual(nxt, 0x1004)

    def test_unpcklps_interleaves_low_dwords(self):
        for mod in TOOLS:
            row, mach, nxt = run(mod, "0f14c1")
            self.assertEqual(row.op, "unpcklps")
            self.assertEqual(mach.xmm[0],
                             0xBBBBBBBB22222222_AAAAAAAA11111111)
            self.assertEqual(nxt, 0x1003)

    def test_memory_source_and_extended_registers(self):
        for mod in TOOLS:
            # 66 0f 14 00: unpcklpd (%rax), %xmm0
            _, mach, _ = run(mod, "660f1400",
                             mem=SRC.to_bytes(16, "little"))
            self.assertEqual(mach.xmm[0],
                             0xBBBBBBBBAAAAAAAA_2222222211111111)
            # 66 45 0f 14 ca: unpcklpd %xmm10, %xmm9
            row, mach, _ = run(mod, "66450f14ca", xmm={9: DST, 10: SRC})
            self.assertEqual((row.a, row.b), (("x", 9), ("x", 10)))
            self.assertEqual(mach.xmm[9],
                             0xBBBBBBBBAAAAAAAA_2222222211111111)

    def test_f2_f3_forms_rejected(self):
        for mod in TOOLS:
            for hexcode in ("f20f14c1", "f30f14c1",
                            "f2660f14c1", "f3660f14c1"):
                code = bytes.fromhex(hexcode) + b"\x90" * 16
                with self.assertRaises(mod.EvidenceError, msg=hexcode):
                    mod.decode(lambda va, n: code[:n], 0x1000)


if __name__ == "__main__":
    unittest.main()
