#!/usr/bin/env python3
"""PEXTRW (66 0F C5 /r ib) in two #115 TWAP tools.

Both interpreters decode and execute the insert sibling PINSRW
(66 0F C4), but PEXTRW fell through to "undecodable opcode 0xf".
PEXTRW copies the imm8[2:0]-selected 16-bit word of the source xmm
register into the destination r32, zero-extended; EFLAGS and the
source xmm are untouched. The source is register-only (mod=11);
the bare MMX form and F2/F3-prefixed forms stay undecodable.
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


MODULES = [load("twap_advance_115"), load("twap_slice_115")]
WORDS = sum(word << (16 * i) for i, word in
            enumerate((0x1111, 0x2222, 0x3333, 0x4444,
                       0x5555, 0x6666, 0x7777, 0x8888)))


def decode(module, code):
    blob = code.ljust(16, b"\x90")
    return module.decode(lambda va, n: blob[va - 0x1000:va - 0x1000 + n],
                         0x1000)


def run(module, code, xmm=None, regs=None):
    row = decode(module, code)
    machine = module.Machine(None)
    for idx, val in (xmm or {}).items():
        machine.xmm[idx] = val
    for idx, val in (regs or {}).items():
        machine.regs[idx] = val
    machine.cf = machine.of = machine.zf = machine.sf = True
    machine.pf = False
    machine.step(row)
    return machine


class PextrwTest(unittest.TestCase):
    def test_extract_each_word_zero_extended(self):
        for module in MODULES:
            for index in range(8):
                # pextrw ecx, xmm0, index
                code = bytes((0x66, 0x0F, 0xC5, 0xC8, index))
                machine = run(module, code, xmm={0: WORDS},
                              regs={1: 0xDEADBEEFCAFEBABE})
                self.assertEqual(machine.regs[1],
                                 0x1111 * (index + 1), module.__name__)
                self.assertEqual(machine.xmm[0], WORDS)
                self.assertTrue(machine.cf and machine.of
                                and machine.zf and machine.sf)
                self.assertFalse(machine.pf)

    def test_imm8_high_bits_ignored(self):
        for module in MODULES:
            # pextrw ecx, xmm0, 0xFB -> word 3
            machine = run(module, bytes((0x66, 0x0F, 0xC5, 0xC8, 0xFB)),
                          xmm={0: WORDS}, regs={1: 0xFFFFFFFFFFFFFFFF})
            self.assertEqual(machine.regs[1], 0x4444, module.__name__)

    def test_rex_registers_and_rex_w_ignored(self):
        for module in MODULES:
            # pextrw r8d, xmm9, 7
            machine = run(module,
                          bytes((0x66, 0x45, 0x0F, 0xC5, 0xC1, 0x07)),
                          xmm={9: WORDS}, regs={8: 0xFFFFFFFFFFFFFFFF})
            self.assertEqual(machine.regs[8], 0x8888, module.__name__)
            # rex.W pextrw ecx, xmm0, 3: destination stays r32
            machine = run(module,
                          bytes((0x66, 0x48, 0x0F, 0xC5, 0xC8, 0x03)),
                          xmm={0: WORDS}, regs={1: 0xFFFFFFFFFFFFFFFF})
            self.assertEqual(machine.regs[1], 0x4444, module.__name__)

    def test_pinsrw_sibling_still_works(self):
        for module in MODULES:
            # pinsrw xmm1, eax, 3
            machine = run(module, bytes((0x66, 0x0F, 0xC4, 0xC8, 0x03)),
                          xmm={1: WORDS}, regs={0: 0x9999})
            self.assertEqual(machine.xmm[1],
                             WORDS & ~(0xFFFF << 48) | 0x9999 << 48,
                             module.__name__)

    def test_rejected_forms(self):
        for module in MODULES:
            for code in (bytes((0x0F, 0xC5, 0xC8, 0x03)),          # MMX
                         bytes((0xF2, 0x66, 0x0F, 0xC5, 0xC8, 0x03)),
                         bytes((0xF3, 0x66, 0x0F, 0xC5, 0xC8, 0x03)),
                         bytes((0x66, 0x0F, 0xC5, 0x0A, 0x03))):    # m src
                with self.assertRaises(module.EvidenceError,
                                       msg=(module.__name__, code.hex())):
                    decode(module, code)


if __name__ == "__main__":
    unittest.main()
