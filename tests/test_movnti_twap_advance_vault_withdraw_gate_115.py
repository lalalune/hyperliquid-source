#!/usr/bin/env python3
"""MOVNTI (0F C3) in node #115 evaluators.

Intel SDM: MOVNTI stores a 32-bit (64-bit with REX.W) general-purpose
register to memory with a non-temporal hint; the stored value is the
plain register value. There is no register-destination form (mod=3 is
#UD) and no 66/F2/F3 form. Both tools decoded the sibling plain store
89 /r (mov r/m, r) but refused 0f c3 08 (movnti %ecx,(%rax)) and
48 0f c3 08 (movnti %rcx,(%rax)) as undecodable.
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


TOOLS = (load("twap_advance_115"), load("vault_withdraw_gate_115"))


class FakeImage:
    def __init__(self, code):
        self.blob = code

    def offset(self, va):
        return va - 0x1000


def run(mod, hexcode, regs=None, preset=None):
    code = bytes.fromhex(hexcode) + b"\x90" * 16
    mach = mod.Machine(FakeImage(code))
    mach.regs[0] = mod.HEAP_BASE
    for index, value in (regs or {}).items():
        mach.regs[index] = value
    if preset is not None:
        mach.memory.write(mod.HEAP_BASE, 8, preset)
    row = mod.decode(mach.read_code, 0x1000)
    return mach, mach.step(row)


class Movnti(unittest.TestCase):
    def test_store32_keeps_upper_memory(self):
        for mod in TOOLS:
            mach, nxt = run(mod, "0fc308", regs={1: 0xDEADBEEFCAFEF00D},
                            preset=0x1122334455667788)
            self.assertEqual(mach.memory.read(mod.HEAP_BASE, 8),
                             0x11223344CAFEF00D)
            self.assertEqual(nxt, 0x1003)

    def test_store64_and_displacement_and_rex(self):
        for mod in TOOLS:
            mach, nxt = run(mod, "480fc308", regs={1: 0x0123456789ABCDEF})
            self.assertEqual(mach.memory.read(mod.HEAP_BASE, 8),
                             0x0123456789ABCDEF)
            self.assertEqual(nxt, 0x1004)
            # movnti %ecx,0x10(%rax)
            mach, nxt = run(mod, "0fc34810", regs={1: 0xA5A5A5A5})
            self.assertEqual(mach.memory.read(mod.HEAP_BASE + 0x10, 4),
                             0xA5A5A5A5)
            self.assertEqual(nxt, 0x1004)
            # movnti %r9,(%rax) via REX.R; movnti %rax,0x8(%r8) via REX.B
            mach, _ = run(mod, "4c0fc308", regs={9: 0xFEEDFACE12345678})
            self.assertEqual(mach.memory.read(mod.HEAP_BASE, 8),
                             0xFEEDFACE12345678)
            mach, _ = run(mod, "490fc34008",
                          regs={0: 0x0BADF00D, 8: mod.HEAP_BASE})
            self.assertEqual(mach.memory.read(mod.HEAP_BASE + 8, 8),
                             0x0BADF00D)

    def test_sibling_and_refused_forms(self):
        for mod in TOOLS:
            # sibling plain store still works
            mach, _ = run(mod, "8908", regs={1: 0x12345678})
            self.assertEqual(mach.memory.read(mod.HEAP_BASE, 4), 0x12345678)
            mach, _ = run(mod, "488908", regs={1: 0x0123456789ABCDEF})
            self.assertEqual(mach.memory.read(mod.HEAP_BASE, 8),
                             0x0123456789ABCDEF)
            for bad in ("660fc308", "f20fc308", "f30fc308", "0fc3c8"):
                with self.assertRaises(mod.EvidenceError, msg=bad):
                    run(mod, bad, regs={1: 1})


if __name__ == "__main__":
    unittest.main()
