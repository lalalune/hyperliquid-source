#!/usr/bin/env python3
"""PREFETCH/PREFETCHW (0F 0D /0, /1) in node #115 evaluators.

Intel SDM: PREFETCH m8 and PREFETCHW m8 are cache hints; the address is
never dereferenced, a bad address faults nothing, and no architectural
state changes. There is no register form (mod=3 is #UD) and /2-/7 are
reserved hints. Both tools decoded the sibling hints 0F 18 /0
(prefetchnta) and 0F AE E8 (lfence) but refused 0f 0d 08
(prefetchw (%rax)) and 0f 0d 00 (prefetch (%rax)) as undecodable.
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


TOOLS = (load("staking_admission_gate115"), load("staking_listed_set115"))


class FakeImage:
    def __init__(self, code):
        self.blob = code

    def offset(self, va):
        return va - 0x1000


def run(mod, hexcode, regs=None):
    code = bytes.fromhex(hexcode) + b"\x90" * 16
    mach = mod.Machine(FakeImage(code))
    mach.memory.write(mod.HEAP_BASE, 8, 0x0123456789ABCDEF)
    for index, value in (regs or {}).items():
        mach.regs[index] = value
    mach.xmm[1] = (1 << 128) - 1
    row = mod.decode(mach.read_code, 0x1000)
    return mach, row, mach.step(row)


class Prefetchw(unittest.TestCase):
    def test_hints_leave_state_untouched(self):
        for mod in TOOLS:
            for hexcode, op in (("0f0d08", "prefetchw"), ("0f0d00", "prefetch")):
                mach, row, nxt = run(mod, hexcode, regs={0: mod.HEAP_BASE})
                self.assertEqual(row.op, op)
                self.assertEqual(nxt, 0x1003)
                self.assertEqual(mach.regs[0], mod.HEAP_BASE)
                self.assertEqual(mach.xmm[1], (1 << 128) - 1)
                self.assertEqual(mach.memory.read(mod.HEAP_BASE, 8),
                                 0x0123456789ABCDEF)
            # Displacement form: prefetchw 0x10(%rax); bad address faults nothing
            mach, row, nxt = run(mod, "0f0d4810", regs={0: 0x41414141000})
            self.assertEqual((row.op, nxt), ("prefetchw", 0x1004))
            # REX.B: prefetchw (%r8)
            mach, row, nxt = run(mod, "410f0d08", regs={8: mod.HEAP_BASE})
            self.assertEqual((row.op, nxt), ("prefetchw", 0x1004))

    def test_sibling_and_refused_forms(self):
        for mod in TOOLS:
            for hexcode, op in (("0f1800", "prefetchnta"), ("0faee8", "lfence")):
                mach, row, nxt = run(mod, hexcode, regs={0: mod.HEAP_BASE})
                self.assertEqual((row.op, nxt), (op, 0x1003))
            for bad in ("0f0dc8",        # mod=3 register operand: #UD
                        "0f0d10",        # /2 reserved hint
                        "0f0d38",        # /7 reserved hint
                        "660f0d08",      # 66 form refused like 0F 18 sibling
                        "f20f0d08",      # F2 form refused
                        "f30f0d08"):     # F3 form refused
                with self.assertRaises(mod.EvidenceError):
                    run(mod, bad, regs={0: mod.HEAP_BASE})


if __name__ == "__main__":
    unittest.main()
