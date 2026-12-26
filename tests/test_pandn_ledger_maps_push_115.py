#!/usr/bin/env python3
"""PANDN (66 0F DF) in two #115 tools.

Both interpreters decode and execute 66-prefixed SSE2 ops
(PAND 66 0F DB in both ledger_maps_115 and ledger_push_115),
but PANDN xmm, xmm/m128 fell through to "unlisted opcode
0f df".  PANDN computes destination = ~destination & source
over the full 128 bits, leaves EFLAGS, the source and memory
untouched, and faults on an unaligned m128 source like the
sibling SSE2 ops.  The 66h prefix is mandatory for the xmm
form; the unprefixed MMX form stays refused (these tools
keep no mm register state).
"""
import importlib.util
import pathlib
import struct
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
for _name in ("elf_index", "fde_extents"):
    sys.modules.setdefault(_name, types.ModuleType(_name))


def load(name):
    spec = importlib.util.spec_from_file_location(
        name, ROOT / "tools" / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


MODULES = [load("ledger_maps_115"), load("ledger_push_115")]
SRC = struct.pack("<4I", 0x11223344, 0x55667788, 0x99aabbcc, 0xddeeff00)
DST = struct.pack("<4I", 0xffffffff, 0x0f0f0f0f, 0x12345678, 0)


def halves(data):
    return [int.from_bytes(data[:8], "little"),
            int.from_bytes(data[8:], "little")]


EXPECT = halves(bytes((~d & 0xff) & s for d, s in zip(DST, SRC)))


def run(module, code, mem=None):
    insn = module.decode_one(code + b"\xc3", 0, 0x1000)
    ret = module.decode_one(b"\xc3", 0, 0x1000 + insn.size)
    machine = module.Machine(None, [insn, ret])
    machine.xmm[1] = halves(DST)
    machine.xmm[2] = halves(SRC)
    machine.zf = machine.cf = True
    if mem is not None:
        arena = machine.arena(0x40)
        machine.regs[0] = arena.base + mem
        machine.store(arena.base, 16,
                      int.from_bytes(SRC, "little"))
        machine.scratch = arena.base
    machine.run(0x1000)
    return machine


class PandnTest(unittest.TestCase):
    def test_sibling_pand_still_decodes(self):
        for module in MODULES:
            machine = run(module, bytes.fromhex("660fdbca"))
            self.assertEqual(
                machine.xmm[1],
                halves(bytes(d & s for d, s in zip(DST, SRC))))

    def test_register_form(self):
        for module in MODULES:
            machine = run(module, bytes.fromhex("660fdfca"))
            self.assertEqual(machine.xmm[1], EXPECT)
            self.assertEqual(machine.xmm[2], halves(SRC))
            self.assertTrue(machine.zf and machine.cf)

    def test_self_pandn_zeroes(self):
        # ~x & x == 0 for every bit.
        for module in MODULES:
            self.assertEqual(
                run(module, bytes.fromhex("660fdfc9")).xmm[1], [0, 0])

    def test_memory_form_and_disp8(self):
        for module in MODULES:
            machine = run(module, bytes.fromhex("660fdf08"), mem=0)
            self.assertEqual(machine.xmm[1], EXPECT)
            self.assertEqual(machine.load(machine.scratch, 16),
                             int.from_bytes(SRC, "little"))
            self.assertTrue(machine.zf and machine.cf)
            # pandn xmm1, [rax+16] reads the stored source.
            machine = run(module, bytes.fromhex("660fdf4810"), mem=-16)
            self.assertEqual(machine.xmm[1], EXPECT)

    def test_rex_r(self):
        for module in MODULES:
            machine = run(module, bytes.fromhex("66440fdfca"))
            # xmm9 starts zeroed: ~0 & source == source.
            self.assertEqual(machine.xmm[9], halves(SRC))
            self.assertEqual(machine.xmm[1], halves(DST))

    def test_unaligned_memory_rejected(self):
        for module in MODULES:
            with self.assertRaises(module.Unmodelled):
                run(module, bytes.fromhex("660fdf08"), mem=8)

    def test_mmx_and_rep_forms_rejected(self):
        for module in MODULES:
            for code in ("0fdfca", "f2660fdfca", "f3660fdfca"):
                with self.assertRaises(module.EvidenceError, msg=code):
                    run(module, bytes.fromhex(code))


if __name__ == "__main__":
    unittest.main()
