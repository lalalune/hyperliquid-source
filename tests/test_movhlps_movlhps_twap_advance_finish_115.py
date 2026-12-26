#!/usr/bin/env python3
"""MOVHLPS (0F 12 /r) / MOVLHPS (0F 16 /r) in node #115 evaluators.

Both tools decode the sibling SSE shuffles (UNPCKHPS 0F 15, SHUFPS
0F C6, MOVAPS/MOVDQA moves) but had no arm for the register forms
0f 12 c1 (movhlps %xmm1,%xmm0) or 0f 16 c1 (movlhps %xmm1,%xmm0),
so both fell through to the undecodable-opcode error. Per Intel SDM:
MOVHLPS copies the source high qword into the destination low qword
(destination high qword unchanged); MOVLHPS copies the source low
qword into the destination high qword (low qword unchanged). The
memory forms are MOVLPS/MOVHPS and the 66/F2/F3-prefixed forms are
other instructions, so those stay refused.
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
sys.path.insert(0, str(ROOT / "tools"))


def load(name):
    spec = importlib.util.spec_from_file_location(
        name, ROOT / "tools" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


TOOLS = (load("twap_advance_115"), load("twap_finish_115"))
DST = 0xAAAAAAAAAAAAAAAA_BBBBBBBBBBBBBBBB
SRC = 0x1111111111111111_2222222222222222
MASK64 = (1 << 64) - 1


class FakeMemory:
    def bytes_at(self, addr, count):
        return b"\x00" * count


def run(mod, hexcode, xmm=None):
    code = bytes.fromhex(hexcode) + b"\x90" * 16
    row = mod.decode(lambda va, n: code[:n], 0x1000)
    mach = mod.Machine.__new__(mod.Machine)
    mach.regs, mach.xmm = [0] * 16, [0] * 16
    mach.memory = FakeMemory()
    for index, value in (xmm or {0: DST, 1: SRC}).items():
        mach.xmm[index] = value
    mach.cf = mach.zf = mach.sf = mach.of = mach.pf = True
    nxt = mach.step(row)
    return row, mach, nxt


class MovhlpsMovlhps(unittest.TestCase):
    def test_movhlps_copies_source_high_to_dest_low(self):
        for mod in TOOLS:
            row, mach, nxt = run(mod, "0f12c1")
            self.assertEqual((row.op, row.a, row.b, row.width),
                             ("movhlps", ("x", 0), ("x", 1), 16))
            self.assertEqual(mach.xmm[0],
                             (DST & ~MASK64) | (SRC >> 64))
            self.assertEqual(mach.xmm[1], SRC)
            self.assertEqual(nxt, 0x1003)
            # Flags are untouched.
            self.assertTrue(mach.cf and mach.zf and mach.sf
                            and mach.of and mach.pf)

    def test_movlhps_copies_source_low_to_dest_high(self):
        for mod in TOOLS:
            row, mach, nxt = run(mod, "0f16c1")
            self.assertEqual((row.op, row.a, row.b, row.width),
                             ("movlhps", ("x", 0), ("x", 1), 16))
            self.assertEqual(mach.xmm[0],
                             (DST & MASK64) | ((SRC & MASK64) << 64))
            self.assertEqual(mach.xmm[1], SRC)
            self.assertEqual(nxt, 0x1003)

    def test_same_register_and_extended_registers(self):
        for mod in TOOLS:
            # movhlps %xmm0,%xmm0: low := high, high kept.
            _, mach, _ = run(mod, "0f12c0", xmm={0: SRC})
            self.assertEqual(mach.xmm[0],
                             (SRC & ~MASK64) | (SRC >> 64))
            # 44 0f 12 c1: movhlps %xmm1,%xmm8 (REX.R)
            row, mach, _ = run(mod, "440f12c1", xmm={8: DST, 1: SRC})
            self.assertEqual(row.a, ("x", 8))
            self.assertEqual(mach.xmm[8],
                             (DST & ~MASK64) | (SRC >> 64))
            # 41 0f 16 c8: movlhps %xmm8,%xmm1 (REX.B)
            row, mach, _ = run(mod, "410f16c8", xmm={1: DST, 8: SRC})
            self.assertEqual(row.b, ("x", 8))
            self.assertEqual(mach.xmm[1],
                             (DST & MASK64) | ((SRC & MASK64) << 64))

    def test_memory_and_prefixed_forms_refused_sibling_ok(self):
        for mod in TOOLS:
            for hexcode in ("0f1208",    # movlps (%rax),%xmm1
                            "0f1608",    # movhps (%rax),%xmm1
                            "660f12c1",  # movlpd form, not movhlps
                            "f30f16c1",  # movshdup, not movlhps
                            "f20f12c1"):  # F2 form is not movhlps
                code = bytes.fromhex(hexcode) + b"\x90" * 16
                with self.assertRaises(mod.EvidenceError, msg=hexcode):
                    mod.decode(lambda va, n: code[:n], 0x1000)
            # Sibling unpckhps 0f 15 c1 still decodes.
            code = bytes.fromhex("0f15c1") + b"\x90" * 16
            row = mod.decode(lambda va, n: code[:n], 0x1000)
            self.assertEqual(row.op, "unpckhps")


if __name__ == "__main__":
    unittest.main()
