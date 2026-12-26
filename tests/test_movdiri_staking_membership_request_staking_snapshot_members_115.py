#!/usr/bin/env python3
"""MOVDIRI (0F 38 F9 /r) in node #115 evaluators.

Intel SDM: MOVDIRI m32, r32 and MOVDIRI m64, r64 (REX.W) store the
source register directly to memory; the stored value and flag
behaviour match the plain MOV store, only the cache/write-combining
hint differs. There is no register form (mod=3 is #UD) and no 66/F2/F3
form. Both tools decoded the sibling MOV store 89 08 but refused
0f 38 f9 08 (movdiri %ecx,(%rax)) and 48 0f 38 f9 08
(movdiri %rcx,(%rax)) as undecodable.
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


TOOLS = (load("staking_membership_request115"),
         load("staking_snapshot_members115"))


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
    row = mod.decode(mach.read_code, 0x1000)
    return mach, row, mach.step(row)


class Movdiri(unittest.TestCase):
    def test_direct_store_32_and_64(self):
        for mod in TOOLS:
            # movdiri %ecx,(%rax): low 32 bits stored, upper memory intact
            mach, row, nxt = run(mod, "0f38f908",
                                 regs={0: mod.HEAP_BASE, 1: 0x1122334455667788})
            self.assertEqual((row.op, nxt), ("mov", 0x1004))
            self.assertEqual(mach.memory.read(mod.HEAP_BASE, 8),
                             0x0123456755667788)
            # movdiri %rcx,(%rax) with REX.W: full 64 bits stored
            mach, row, nxt = run(mod, "480f38f908",
                                 regs={0: mod.HEAP_BASE, 1: 0x1122334455667788})
            self.assertEqual((row.op, nxt), ("mov", 0x1005))
            self.assertEqual(mach.memory.read(mod.HEAP_BASE, 8),
                             0x1122334455667788)
            # Displacement: movdiri %ecx,0x10(%rax)
            mach, row, nxt = run(mod, "0f38f94810",
                                 regs={0: mod.HEAP_BASE, 1: 0xAABBCCDD})
            self.assertEqual(nxt, 0x1005)
            self.assertEqual(mach.memory.read(mod.HEAP_BASE + 0x10, 4),
                             0xAABBCCDD)
            # REX.R source r9, REX.B base r8: movdiri %r9d,(%r8)
            mach, row, nxt = run(mod, "450f38f908",
                                 regs={8: mod.HEAP_BASE, 9: 0xDEADBEEF})
            self.assertEqual(nxt, 0x1005)
            self.assertEqual(mach.memory.read(mod.HEAP_BASE, 4), 0xDEADBEEF)

    def test_sibling_and_refused_forms(self):
        for mod in TOOLS:
            # Sibling plain MOV store still works
            mach, row, nxt = run(mod, "8908",
                                 regs={0: mod.HEAP_BASE, 1: 0x55667788})
            self.assertEqual((row.op, nxt), ("mov", 0x1002))
            self.assertEqual(mach.memory.read(mod.HEAP_BASE, 4), 0x55667788)
            for bad in ("0f38f9c8",        # mod=3 register operand: #UD
                        "660f38f908",      # 66 form: (bad) per objdump
                        "f20f38f908",      # F2 form refused
                        "f30f38f908"):     # F3 form refused
                with self.assertRaises(mod.EvidenceError):
                    run(mod, bad, regs={0: mod.HEAP_BASE})


if __name__ == "__main__":
    unittest.main()
