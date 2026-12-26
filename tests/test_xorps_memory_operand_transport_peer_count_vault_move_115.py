#!/usr/bin/env python3
"""XORPS/XORPD xmm, xmm/m128 memory operand, node #115 evaluators.

Intel SDM: 0F 57 /r is XORPS xmm1, xmm2/m128 (66 0F 57 is XORPD);
the memory form loads the full 128 bits and, as a legacy-SSE m128
operand, requires 16-byte alignment (#GP otherwise).

transport_peer_count_115 decoded every operand as an XMM register
named by the ModRM rm/base field, so 0f 57 08 (xorps xmm1, [rax])
executed as xmm1 ^= xmm0 and 0f 57 09 (xorps xmm1, [rcx]) as
xmm1 ^= xmm1, never reading memory.  vault_move_115 loaded the m128
but accepted an unaligned address instead of faulting.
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


TRANSPORT = load("transport_peer_count_115")
VAULT = load("vault_move_115")
ADDR = 0x10000
MEM = 0x0F0E0D0C0B0A09080706050403020100
DST = 0xFF00FF00FF00FF00FF00FF00FF00FF00


def run_transport(hexcode, addr=ADDR):
    code = bytes.fromhex(hexcode) + b"\x90" * 16
    row = TRANSPORT.decode(code, 0x1000, 0x1000)
    mach = TRANSPORT.Machine.__new__(TRANSPORT.Machine)
    mach.fresh()
    mach.mem.map(ADDR, 0x1000)
    mach.mem.put(ADDR, MEM, 16)
    mach.regs[0] = mach.regs[1] = addr
    mach.xmm[0] = 0xAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
    mach.xmm[1] = DST
    mach.step(row)
    return mach


def run_vault(hexcode, addr=ADDR):
    code = bytes.fromhex(hexcode) + b"\x90" * 16
    form = VAULT.decode(code, 0x1000)
    mach = VAULT.Machine.__new__(VAULT.Machine)
    mach.image = None
    mach.override = {}
    mach.cache = {0x1000: form}
    mach.regs = [0] * 16
    mach.xmm = [0] * 16
    mach.zf = mach.sf = mach.cf = mach.pf = False
    mach.of = False
    mach.regions = []
    mach.stubs = {}
    mach.words = {}
    mach.steps = 0
    mach.writes = set()
    mach.stops = {}
    mach.add_region(ADDR, 0x1000)
    mach.store(ADDR, 16, MEM)
    mach.regs[0] = mach.regs[1] = addr
    mach.xmm[0] = 0xAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
    mach.xmm[1] = DST
    mach.step(0x1000)
    return mach


class XorpsMemoryOperand(unittest.TestCase):
    def test_transport_memory_operand_loads_m128_not_xmm_base(self):
        # xorps xmm1, [rax] / xorps xmm1, [rcx]: memory, not xmm0/xmm1.
        for hexcode in ("0f5708", "0f5709"):
            mach = run_transport(hexcode)
            self.assertEqual(mach.xmm[1], DST ^ MEM, hexcode)

    def test_transport_register_operand_unchanged(self):
        mach = run_transport("0f57c8")  # xorps xmm1, xmm0
        self.assertEqual(mach.xmm[1], DST ^ 0xAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA)

    def test_transport_unaligned_m128_faults(self):
        with self.assertRaises(TRANSPORT.Fault):
            run_transport("0f5708", addr=ADDR + 1)

    def test_vault_aligned_memory_operand_loads_m128(self):
        mach = run_vault("0f5708")  # xorps xmm1, [rax]
        self.assertEqual(mach.xmm[1], DST ^ MEM)

    def test_vault_register_operand_unchanged(self):
        mach = run_vault("0f57c8")  # xorps xmm1, xmm0
        self.assertEqual(mach.xmm[1], DST ^ 0xAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA)

    def test_vault_unaligned_m128_faults(self):
        with self.assertRaises(VAULT.ToolError):
            run_vault("0f5708", addr=ADDR + 1)


if __name__ == "__main__":
    unittest.main()
