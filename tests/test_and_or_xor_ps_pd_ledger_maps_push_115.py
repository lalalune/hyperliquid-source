#!/usr/bin/env python3
"""ANDPS/ANDPD/ANDNPS/ANDNPD/ORPS/ORPD (0F 54/55/56) in two #115 tools.

Both ledger interpreters decoded only the XOR member of the packed
logical family (0F 57, no prefix = XORPS, 66h = XORPD) and rejected
0F 54/55/56 with "unlisted opcode"; the XOR executor also refused any
source other than the destination register itself.  The whole family
is bitwise over the 128 bits, a memory source must be 16-byte aligned,
F2/F3 forms do not exist, and EFLAGS are untouched.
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


MODULES = [load("ledger_maps_115"), load("ledger_push_115")]
VA = 0x1000
DEST = [0xFF00FF00FF00FF00, 0xAAAAAAAAAAAAAAAA]
SRC = [0x0FF00FF00FF00FF0, 0xCCCCCCCCCCCCCCCC]
EXPECTED = {
    "54": [0x0F000F000F000F00, 0x8888888888888888],   # and:  d & s
    "55": [0x00F000F000F000F0, 0x4444444444444444],   # andn: ~d & s
    "56": [0xFFF0FFF0FFF0FFF0, 0xEEEEEEEEEEEEEEEE],   # or:   d | s
    "57": [0xF0F0F0F0F0F0F0F0, 0x6666666666666666],   # xor:  d ^ s
}


class Image:
    def in_rodata(self, va, size):
        return False

    def read(self, va, size):
        raise AssertionError("no rodata in this test")


def run(module, code, xmm=None, regs=None, mem=None):
    insns = [module.decode_one(code, 0, VA),
             module.decode_one(b"\xc3", 0, VA + len(code))]
    machine = module.Machine(Image(), insns)
    for r, v in (xmm or {}).items():
        machine.xmm[r] = list(v)
    for r, v in (regs or {}).items():
        machine.regs[r] = v
    if mem is not None:
        arena = machine.arena(64, strict=False)
        machine.store(arena.base, 8, mem[0])
        machine.store(arena.base + 8, 8, mem[1])
        machine.regs[0] = arena.base
    machine.cf = machine.zf = machine.sf = machine.of = machine.pf = True
    machine.run(VA)
    return machine


class AndOrXorPsPd(unittest.TestCase):
    def test_family_ps_and_pd(self):
        for module in MODULES:
            for opcode, expected in EXPECTED.items():
                for prefix in ("", "66"):
                    code = bytes.fromhex(prefix + "0f" + opcode + "c1")
                    with self.subTest(module=module.__name__, code=code.hex()):
                        m = run(module, code, xmm={0: DEST, 1: SRC})
                        self.assertEqual(m.xmm[0], expected)
                        self.assertEqual(m.xmm[1], SRC)
                        self.assertTrue(
                            (m.cf, m.zf, m.sf, m.of, m.pf) ==
                            (True, True, True, True, True))

    def test_self_xor_still_zeroes(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = run(module, bytes.fromhex("0f57c0"), xmm={0: DEST})
                self.assertEqual(m.xmm[0], [0, 0])

    def test_rex_and_memory_source(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                # 66 44 0f 54 c1 = andpd %xmm1, %xmm8 (REX.R destination)
                m = run(module, bytes.fromhex("66440f54c1"),
                        xmm={8: DEST, 1: SRC})
                self.assertEqual(m.xmm[8], EXPECTED["54"])
                # 41 0f 56 c0 = orps %xmm8, %xmm0 (REX.B source)
                m = run(module, bytes.fromhex("410f56c0"),
                        xmm={0: DEST, 8: SRC})
                self.assertEqual(m.xmm[0], EXPECTED["56"])
                # 0f 55 00 = andnps (%rax), %xmm0, aligned m128 source
                m = run(module, bytes.fromhex("0f5500"),
                        xmm={0: DEST}, mem=SRC)
                self.assertEqual(m.xmm[0], EXPECTED["55"])

    def test_refused_forms(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                # F2/F3 packed-logical forms do not exist.
                for code in ("f20f54c1", "f30f56c1", "f2660f55c1"):
                    with self.assertRaises(module.EvidenceError):
                        module.decode_one(bytes.fromhex(code), 0, VA)
                # A misaligned m128 source faults, as on hardware.
                insns = [module.decode_one(bytes.fromhex("0f5400"), 0, VA),
                         module.decode_one(b"\xc3", 0, VA + 3)]
                machine = module.Machine(Image(), insns)
                arena = machine.arena(64, strict=False)
                machine.regs[0] = arena.base + 8
                with self.assertRaises(module.Unmodelled):
                    machine.run(VA)


if __name__ == "__main__":
    unittest.main()
