#!/usr/bin/env python3
"""PSRLDQ/PSLLDQ/PSLLQ (66 0F 73 /3,/7,/6) in node #115 evaluators.

Intel SDM group 12: 66 0F 73 /2 is PSRLQ, /3 PSRLDQ (shift the
whole 128-bit operand right by imm8 bytes), /6 PSLLQ and /7 PSLLDQ
(shift left by imm8 bytes). Both tools decoded only /2, refusing
66 0f 73 d8 04 (psrldq $4,%xmm0), 66 0f 73 f8 04 (pslldq $4,%xmm0)
and 66 0f 73 f1 04 (psllq $4,%xmm1) as "unsupported vector shift",
and accepted the #UD F2/F3-prefixed PSRLQ form.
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
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / f"{name}.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


TOOLS = (load("vault_amount_helper115"), load("vault_base_conversion115"))
# little-endian bytes 00 11 22 ... ff
VALUE = 0xFFEEDDCCBBAA9988_7766554433221100


class FakeMemory:
    def __init__(self, data):
        self.data = data

    def bytes_at(self, addr, count):
        return self.data[addr:addr + count]


def run(mod, hexcode, xmm=None):
    code = bytes.fromhex(hexcode) + b"\x90" * 16
    row = mod.decode(lambda va, n: code[:n], 0x1000)
    mach = mod.Machine.__new__(mod.Machine)
    mach.regs, mach.xmm = [0] * 16, [0] * 16
    mach.memory = FakeMemory(b"")
    for index, value in (xmm or {0: VALUE, 1: VALUE}).items():
        mach.xmm[index] = value
    mach.cf = mach.zf = mach.sf = mach.of = mach.pf = False
    nxt = mach.step(row)
    return row, mach, nxt


class Group12Shifts(unittest.TestCase):
    def test_psrldq_shifts_whole_register_by_bytes(self):
        for mod in TOOLS:
            row, mach, nxt = run(mod, "660f73d804")
            self.assertEqual((row.op, row.a, row.b, row.width),
                             ("psrldq", ("x", 0), ("i", 4), 16))
            self.assertEqual(mach.xmm[0], VALUE >> 32)
            self.assertEqual(nxt, 0x1005)
            # imm8 >= 16 zeroes the register; imm8 = 0 is a no-op.
            _, mach, _ = run(mod, "660f73d810")
            self.assertEqual(mach.xmm[0], 0)
            _, mach, _ = run(mod, "660f73d800")
            self.assertEqual(mach.xmm[0], VALUE)

    def test_pslldq_shifts_whole_register_by_bytes(self):
        for mod in TOOLS:
            row, mach, nxt = run(mod, "660f73f804")
            self.assertEqual((row.op, row.a, row.b),
                             ("pslldq", ("x", 0), ("i", 4)))
            self.assertEqual(mach.xmm[0],
                             (VALUE << 32) & ((1 << 128) - 1))
            self.assertEqual(nxt, 0x1005)
            _, mach, _ = run(mod, "660f73f8ff")
            self.assertEqual(mach.xmm[0], 0)

    def test_psllq_shifts_each_qword_lane(self):
        for mod in TOOLS:
            row, mach, _ = run(mod, "660f73f104")
            self.assertEqual((row.op, row.a, row.b),
                             ("psllq", ("x", 1), ("i", 4)))
            mask = (1 << 64) - 1
            self.assertEqual(
                mach.xmm[1],
                (((VALUE & mask) << 4) & mask)
                | ((((VALUE >> 64) << 4) & mask) << 64))
            # imm8 >= 64 zeroes both lanes; PSRLQ /2 still works.
            _, mach, _ = run(mod, "660f73f140")
            self.assertEqual(mach.xmm[1], 0)
            row, mach, _ = run(mod, "660f73d004")
            self.assertEqual(row.op, "psrlq")
            self.assertEqual(
                mach.xmm[0],
                ((VALUE & mask) >> 4) | (((VALUE >> 64) >> 4) << 64))

    def test_extended_register_and_ud_forms_rejected(self):
        for mod in TOOLS:
            # 66 41 0f 73 d8 01: psrldq $1, %xmm8 (REX.B)
            row, mach, _ = run(mod, "66410f73d801", xmm={8: VALUE})
            self.assertEqual(row.a, ("x", 8))
            self.assertEqual(mach.xmm[8], VALUE >> 8)
            for hexcode in ("f2660f73d004", "f3660f73d804",  # F2/F3 #UD
                            "660f73c804",   # /1 reserved
                            "660f73e804",   # /5 reserved
                            "660f731804"):  # memory operand #UD
                code = bytes.fromhex(hexcode) + b"\x90" * 16
                with self.assertRaises(mod.EvidenceError, msg=hexcode):
                    mod.decode(lambda va, n: code[:n], 0x1000)


if __name__ == "__main__":
    unittest.main()
