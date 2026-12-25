#!/usr/bin/env python3
"""MOV r8, imm8 (B0-B7) in the #115 interpreters.

Neither action_prior_key_wrapper_115 nor action_router_115 decoded
B0-B7, although both already decode the B8-BF immediate forms.
Without any REX, B4-B7 write AH/CH/DH/BH; with a REX they write the
low bytes spl/bpl/sil/dil, and REX.B extends to r8b-r15b.  Only the
addressed byte changes and no flag moves.
"""
import importlib.util
import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
stub = types.ModuleType("elf_index")
stub.sections = lambda blob: []
sys.modules.setdefault("elf_index", stub)


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / "tools" / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


PRIOR = load("action_prior_key_wrapper_115")
ROUTER = load("action_router_115")
CODE = 0x100000
DATA = 0x200000


class FakeCode:
    def __init__(self, code):
        self.code = code.ljust(0x40, b"\x90")

    def byte_at(self, va):
        return self.code[va - CODE]


def run_prior(code, regs=None):
    emu = PRIOR.Machine(FakeCode(code), {})
    emu.rip = CODE
    for i, v in (regs or {}).items():
        emu.r[i] = v
    emu.f = dict(z=1, s=1, c=1, o=1, p=1)
    emu.step()
    return emu


class FakeRouterImage:
    def __init__(self, code):
        self.code = code.ljust(0x40, b"\x90")

    def byte(self, va):
        return self.code[va - CODE]

    def read(self, va, n):
        return self.code[va - CODE:va - CODE + n]


def run_router(code, regs=None):
    emu = ROUTER.Emu(FakeRouterImage(code), 0, False, [],
                     (DATA, DATA + 0x100, DATA + 0x200, DATA + 0x300))
    emu.rip = CODE
    for i, v in (regs or {}).items():
        emu.r[i] = v
    emu.cf = emu.zf = emu.pf = True
    emu.step()
    return emu


class MovR8Imm8(unittest.TestCase):
    def check(self, run, flags):
        e = run(b"\xb0\x5a", {0: 0xDEADBEEF12345678})
        self.assertEqual((e.r[0], e.rip), (0xDEADBEEF1234565A, CODE + 2))
        self.assertEqual(flags(e), (1, 1, 1))
        # B4 without REX is AH: bits 8-15 of rax, low byte preserved.
        e = run(b"\xb4\xa5", {0: 0xDEADBEEF12345678})
        self.assertEqual((e.r[0], e.rip), (0xDEADBEEF1234A578, CODE + 2))
        # 40 B4 is SPL: low byte of rsp.
        e = run(b"\x40\xb4\x3c", {4: 0xDEADBEEF12345678})
        self.assertEqual((e.r[4], e.rip), (0xDEADBEEF1234563C, CODE + 3))
        # 41 B7 is R15B via REX.B.
        e = run(b"\x41\xb7\x99", {15: 0xDEADBEEF12345678})
        self.assertEqual((e.r[15], e.rip), (0xDEADBEEF12345699, CODE + 3))

    def test_prior(self):
        self.check(run_prior, lambda e: (e.f['c'], e.f['z'], e.f['p']))

    def test_router(self):
        self.check(run_router, lambda e: (e.cf, e.zf, e.pf))


if __name__ == "__main__":
    unittest.main()
