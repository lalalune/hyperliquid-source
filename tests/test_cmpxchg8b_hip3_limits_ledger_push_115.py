#!/usr/bin/env python3
"""CMPXCHG8B/CMPXCHG16B (0F C7 /1) in two #115 tools.

Both interpreters rejected 0F C7 /1 even though sibling tools
(gas_auction_price, qty_map_entry) already decode and execute it.
The 8-byte form compares EDX:EAX with m64 and stores ECX:EBX on
equality; REX.W widens to the 16-byte RDX:RAX / RCX:RBX form,
which faults on a non-16-byte-aligned address.  ZF reports the
comparison, a mismatch loads the memory value into EDX:EAX /
RDX:RAX, LOCK is accepted on this form only, and the register,
/0, 66h and F2/F3 forms stay refused.
"""
import importlib.util
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))


def load(name):
    spec = importlib.util.spec_from_file_location(
        name, ROOT / "tools" / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


HIP3 = load("hip3_limits_schema_codec_115")
LEDGER = load("ledger_push_115")
VA = 0x1000
ADDR = 0x1000_0000  # 16-byte aligned scratch in both harnesses


class Image:
    def __init__(self, code):
        self.code = code.ljust(16, b"\x90")
        self.cache = {}

    def read(self, va, n):
        return self.code[va - VA:va - VA + n]


def run_hip3(code, regs, mem_value, mem_size=16, addr=ADDR):
    machine = HIP3.Machine(Image(code + b"\xc3"), {})
    machine.store(addr, mem_value, mem_size)
    for r, v in regs.items():
        machine.regs[r] = v
    machine.regs[6] = addr  # rsi = operand address
    machine.run(VA)
    return machine, machine.load(addr, mem_size)


def run_ledger(code, regs, mem_value, mem_size=16, addr=ADDR):
    code = code + b"\xc3"
    insns, i = [], 0
    while i < len(code):
        ins = LEDGER.decode_one(code, i, VA + i)
        insns.append(ins)
        i += ins.size
    machine = LEDGER.Machine(None, insns)
    arena = machine.arena(0x1000, strict=False)
    base = arena.base + (addr - ADDR)
    machine.store(base, mem_size, mem_value)
    for r, v in regs.items():
        machine.regs[r] = v
    machine.regs[6] = base
    machine.run(VA)
    return machine, machine.load(base, mem_size)


RUNNERS = [(HIP3, run_hip3, (HIP3.Reject,)),
           (LEDGER, run_ledger, (LEDGER.EvidenceError, LEDGER.Unmodelled))]


class Cmpxchg8b(unittest.TestCase):
    def test_8b_match_stores_and_mismatch_loads(self):
        wanted = 0x11223344_55667788
        stored = 0x99AABBCC_DDEEFF00
        regs = {0: 0xFFFF_FFFF_55667788, 2: 0xEEEE_EEEE_11223344,
                1: 0xDDDD_DDDD_99AABBCC, 3: 0xCCCC_CCCC_DDEEFF00}
        for module, run, _ in RUNNERS:
            with self.subTest(module=module.__name__):
                # 0f c7 0e = cmpxchg8b [rsi]; upper halves ignored.
                m, mem = run(bytes.fromhex("0fc70e"), regs, wanted, 8)
                self.assertTrue(m.zf)
                self.assertEqual(mem, stored)
                self.assertEqual(m.regs[0], regs[0])
                self.assertEqual(m.regs[2], regs[2])
                # Mismatch: EDX:EAX load zero-extended, memory kept.
                m, mem = run(bytes.fromhex("0fc70e"), regs,
                             0x01020304_05060708, 8)
                self.assertFalse(m.zf)
                self.assertEqual(mem, 0x01020304_05060708)
                self.assertEqual(m.regs[0], 0x05060708)
                self.assertEqual(m.regs[2], 0x01020304)

    def test_16b_lock_and_alignment(self):
        wanted = 0x0123456789ABCDEF_FEDCBA9876543210
        stored = 0x1111222233334444_5555666677778888
        regs = {0: wanted & (1 << 64) - 1, 2: wanted >> 64,
                3: stored & (1 << 64) - 1, 1: stored >> 64}
        for module, run, errors in RUNNERS:
            with self.subTest(module=module.__name__):
                # f0 48 0f c7 0e = lock cmpxchg16b [rsi]
                m, mem = run(bytes.fromhex("f0480fc70e"), regs, wanted)
                self.assertTrue(m.zf)
                self.assertEqual(mem, stored)
                m, mem = run(bytes.fromhex("480fc70e"), regs, stored)
                self.assertFalse(m.zf)
                self.assertEqual(m.regs[0], stored & (1 << 64) - 1)
                self.assertEqual(m.regs[2], stored >> 64)
                self.assertEqual(mem, stored)
                # 16B form at an 8-byte-aligned address faults.
                with self.assertRaises(errors):
                    run(bytes.fromhex("480fc70e"), regs, wanted,
                        addr=ADDR + 8)
                # LOCK on a plain nop is not a lockable form.
                with self.assertRaises(errors):
                    run(bytes.fromhex("f090"), regs, wanted)

    def test_refused_forms(self):
        regs = {0: 0, 1: 0, 2: 0, 3: 0}
        for module, run, errors in RUNNERS:
            with self.subTest(module=module.__name__):
                for code in ("0fc7c8",    # /1 but register operand
                             "0fc706",    # /0 m64
                             "660fc70e",  # 66h form
                             "f20fc70e",  # F2-prefixed
                             "f30fc70e"):  # F3-prefixed
                    with self.assertRaises(errors, msg=code):
                        run(bytes.fromhex(code), regs, 0, 8)


if __name__ == "__main__":
    unittest.main()
