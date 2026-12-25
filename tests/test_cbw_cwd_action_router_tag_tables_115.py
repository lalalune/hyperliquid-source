#!/usr/bin/env python3
"""CBW/CWDE/CDQE (98) and CWD/CDQ/CQO (99) in the #115 interpreters.

Neither action_router_115 nor action_tag_tables_115 decoded 98 or 99,
although both model the accumulator registers: 98 sign-extends
AL/AX/EAX into AX/EAX/RAX and 99 fills DX/EDX/RDX with the sign of
AX/EAX/RAX.  The 16-bit forms preserve the upper bits, the 32-bit
forms zero-extend, and neither instruction changes any flag.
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


ROUTER = load("action_router_115")
TABLES = load("action_tag_tables_115")
M64 = (1 << 64) - 1
CODE = 0x100000
DATA = 0x200000


class FakeRouterImage:
    def __init__(self, code):
        self.code = code.ljust(0x40, b"\x90")

    def byte(self, va):
        return self.code[va - CODE]

    def read(self, va, n):
        return self.code[va - CODE:va - CODE + n]


def run_router(code, rax=0, rdx=0):
    emu = ROUTER.Emu(FakeRouterImage(code), 0, False, [],
                     (DATA, DATA + 0x100, DATA + 0x200, DATA + 0x300))
    emu.rip = CODE
    emu.r[0], emu.r[2] = rax, rdx
    emu.cf = emu.zf = emu.pf = True
    emu.step()
    return emu


class FakeImage:
    def __init__(self, code):
        self.code = code.ljust(0x40, b"\x90")

    def read(self, va, n):
        return self.code[va - CODE:va - CODE + n]


def run_tables(code, rax=0, rdx=0):
    mem = TABLES.Mem(FakeImage(code))
    mem.add(DATA, 0x100)
    emu = TABLES.Emu(mem)
    emu.rip = CODE
    emu.r[0], emu.r[2] = rax, rdx
    emu.cf = emu.zf = 1
    emu.step()
    return emu


class RouterCbwCwd(unittest.TestCase):
    def test_cwde_sign_extends_ax_and_zero_extends(self):
        e = run_router(b"\x98", rax=0xDEADBEEF12348001)
        self.assertEqual((e.r[0], e.rip), (0xFFFF8001, CODE + 1))
        e = run_router(b"\x98", rax=0xDEADBEEF12347FFF)
        self.assertEqual(e.r[0], 0x00007FFF)
        self.assertTrue(e.cf and e.zf and e.pf)

    def test_cdqe_sign_extends_eax(self):
        e = run_router(b"\x48\x98", rax=0x1234567880000001)
        self.assertEqual((e.r[0], e.rip), (0xFFFFFFFF80000001, CODE + 2))
        e = run_router(b"\x48\x98", rax=0x123456787FFFFFFF)
        self.assertEqual(e.r[0], 0x7FFFFFFF)

    def test_cdq_fills_edx_with_eax_sign(self):
        e = run_router(b"\x99", rax=0x80000000, rdx=0xDEADBEEF12345678)
        self.assertEqual((e.r[2], e.rip), (0xFFFFFFFF, CODE + 1))
        e = run_router(b"\x99", rax=0x7FFFFFFF, rdx=0xDEADBEEF12345678)
        self.assertEqual(e.r[2], 0)
        self.assertTrue(e.cf and e.zf and e.pf)

    def test_cqo_fills_rdx_with_rax_sign(self):
        e = run_router(b"\x48\x99", rax=1 << 63)
        self.assertEqual((e.r[2], e.rip), (M64, CODE + 2))
        e = run_router(b"\x48\x99", rax=(1 << 63) - 1, rdx=M64)
        self.assertEqual(e.r[2], 0)


class TablesCbwCwd(unittest.TestCase):
    def test_cbw_preserves_upper_bits(self):
        e = run_tables(b"\x66\x98", rax=0x123456789ABCDE80)
        self.assertEqual((e.r[0], e.rip), (0x123456789ABCFF80, CODE + 2))
        e = run_tables(b"\x66\x98", rax=0x123456789ABCDE7F)
        self.assertEqual(e.r[0], 0x123456789ABC007F)
        self.assertEqual((e.cf, e.zf), (1, 1))

    def test_cwde_and_cdqe(self):
        e = run_tables(b"\x98", rax=0xDEADBEEF12348001)
        self.assertEqual((e.r[0], e.rip), (0xFFFF8001, CODE + 1))
        e = run_tables(b"\x48\x98", rax=0x1234567880000001)
        self.assertEqual((e.r[0], e.rip), (0xFFFFFFFF80000001, CODE + 2))

    def test_cwd_preserves_upper_bits(self):
        e = run_tables(b"\x66\x99", rax=0x8000, rdx=0x123456789ABCDEF0)
        self.assertEqual((e.r[2], e.rip), (0x123456789ABCFFFF, CODE + 2))
        e = run_tables(b"\x66\x99", rax=0x7FFF, rdx=0x123456789ABCDEF0)
        self.assertEqual(e.r[2], 0x123456789ABC0000)
        self.assertEqual((e.cf, e.zf), (1, 1))

    def test_cdq_and_cqo(self):
        e = run_tables(b"\x99", rax=0x80000000, rdx=0xDEADBEEF12345678)
        self.assertEqual((e.r[2], e.rip), (0xFFFFFFFF, CODE + 1))
        e = run_tables(b"\x48\x99", rax=1 << 63)
        self.assertEqual((e.r[2], e.rip), (M64, CODE + 2))
        e = run_tables(b"\x48\x99", rax=(1 << 63) - 1, rdx=M64)
        self.assertEqual(e.r[2], 0)


if __name__ == "__main__":
    unittest.main()
