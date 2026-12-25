#!/usr/bin/env python3
"""PSUBUSW (66 0F D9) in the abci state-save tools.

Both tools run concrete node #115 bodies on the shared
decimal_scaled_u64 evaluator with their own Machine.step()/sse()
overrides (generic save 0x50dd9d0/0x50deb30, parent preparation
0x15020f0, atomic writer 0x15024a0; timed save 0x26a2c80 and
plain twins 0x4e4a960/0x4e4ac70), which model neighbouring SSE
forms but rejected PSUBUSW, the unsigned saturated 16-bit-lane
subtraction: `66 0f d9 ca` raised ToolError "instruction
(15, 217) ... is not modelled" in both.
"""
import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import decimal_scaled_u64 as cpu  # noqa: E402
import abci_state_save_generic_115 as generic  # noqa: E402
import abci_state_save_timed_115 as timed  # noqa: E402

MODULES = ((generic, generic.SAVE_A), (timed, timed.FULL))


def lanes(values):
    return struct.pack("<8H", *values)


def run(mod, start, code, xmm=None, regs=None, mem=None):
    class Image(cpu.Image):
        def __init__(self):
            self.data = code + b"\x90" * 32
            self.text_va, self.text_off = 0x1000, 0
            self.text_size = len(self.data)
            self.cache = {}
            self.slots = {slot: 0x6000000 + i
                          for i, slot in enumerate(mod.SLOTS.values())}
            self.rodata = (0, 0, 0)

    machine = mod.Machine(Image(), {}, start)
    machine.pc = 0x1000
    for reg, value in (xmm or {}).items():
        machine.xmm[reg] = lanes(value)
    for reg, value in (regs or {}).items():
        machine.set_reg(reg, value)
    for addr, value in (mem or {}).items():
        machine.store(addr, 8, struct.unpack("<Q", lanes(value)[:8])[0])
        machine.store(addr + 8, 8, struct.unpack("<Q", lanes(value)[8:])[0])
    machine.flags = [True, True, True, True, True]
    machine.step()
    return machine


class PsubuswTest(unittest.TestCase):
    def test_register_saturation(self):
        # psubusw xmm1, xmm2
        a = [0x0000, 0x0001, 0x0005, 0x8000, 0xFFFF, 0x1000, 0x7FFF, 0x4000]
        b = [0x0001, 0x0001, 0x0003, 0x8001, 0x0001, 0x2000, 0x7FFE, 0x4000]
        want = [max(x - y, 0) for x, y in zip(a, b)]
        # spot-check saturation independently of the loop above
        self.assertEqual(want[:6],
                         [0x0000, 0x0000, 0x0002, 0x0000, 0xFFFE, 0x0000])
        for mod, start in MODULES:
            m = run(mod, start, bytes.fromhex("660fd9ca"),
                    xmm={1: a, 2: b})
            self.assertEqual(m.xmm[1], lanes(want), mod.__name__)
            self.assertEqual(m.flags, [True] * 5, mod.__name__)
            self.assertEqual(m.pc, 0x1004, mod.__name__)

    def test_memory_source_aligned(self):
        # psubusw xmm1, [rax]
        addr = cpu.INPUT
        for mod, start in MODULES:
            m = run(mod, start, bytes.fromhex("660fd908"),
                    xmm={1: [0x0010] * 8}, regs={cpu.RAX: addr},
                    mem={addr: [0x0011] + [0x000F] * 7})
            self.assertEqual(m.xmm[1], lanes([0x0000] + [0x0001] * 7),
                             mod.__name__)

    def test_memory_source_unaligned_faults(self):
        # psubusw xmm1, [rax+3]
        addr = cpu.INPUT
        for mod, start in MODULES:
            with self.assertRaises(cpu.ToolError, msg=mod.__name__):
                run(mod, start, bytes.fromhex("660fd94803"),
                    xmm={1: [0x0010] * 8}, regs={cpu.RAX: addr},
                    mem={addr + 3: [0x0001] * 8})

    def test_rip_relative_source(self):
        # psubusw xmm1, [rip+0x1008] at 0x1000: source at 0x2010,
        # seeded through the machine memory dict by address.
        for mod, start in MODULES:
            m = run(mod, start, bytes.fromhex("660fd90d08100000"),
                    xmm={1: [0x0005] * 8},
                    mem={0x2010: [0x0002] * 8})
            self.assertEqual(m.xmm[1], lanes([0x0003] * 8), mod.__name__)

    def test_rex_extended_registers(self):
        # psubusw xmm9, xmm11
        for mod, start in MODULES:
            m = run(mod, start, bytes.fromhex("66450fd9cb"),
                    xmm={9: [0x0000] * 8, 11: [0x0001] * 8})
            self.assertEqual(m.xmm[9], lanes([0x0000] * 8), mod.__name__)

    def test_mmx_and_rep_forms_refused(self):
        for mod, start in MODULES:
            for code in ("0fd9ca", "f30fd9ca", "66f30fd9ca",
                         "f2660fd9ca", "f20fd9ca"):
                with self.assertRaises(cpu.ToolError,
                                       msg=(mod.__name__, code)):
                    run(mod, start, bytes.fromhex(code),
                        xmm={1: [0x0001] * 8, 2: [0x0001] * 8})


if __name__ == "__main__":
    unittest.main()
