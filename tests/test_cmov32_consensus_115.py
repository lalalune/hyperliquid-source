#!/usr/bin/env python3
"""CMOVcc r32 in the consensus-block-batch and consensus-signer-front
x86 interpreters (node #115): a false condition must leave the whole
64-bit destination register untouched (no zero-extension of the upper
half) and must not touch the source operand at all (a false CMOVcc
from an unmapped address does not halt); a true condition writes the
32-bit source zero-extended."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import consensus_block_batch_115 as block_batch  # noqa: E402
import consensus_signer_front_115 as signer_front  # noqa: E402

CODE = 0x100000
MODULES = (block_batch, signer_front)
DEST = 0x1122334455667788
SRC = 0x99AABBCCDDEEFF00


class Image:
    def __init__(self, code, error):
        self.blob = code + b'\xc3' + bytes(64)
        self.error = error

    def offset(self, va):
        if not CODE <= va < CODE + len(self.blob):
            raise self.error(hex(va))
        return va - CODE


def run(mod, code, zf, setup=None):
    row = mod.decode(lambda v, n: (code + b'\x90' * 16)[:n], CODE)
    m = mod.Machine(Image(code, mod.EvidenceError))
    m.regs[mod.RAX] = DEST
    m.regs[mod.RCX] = SRC
    m.zf = zf
    m.sf = m.cf = m.of = m.pf = True
    if setup is not None:
        setup(mod, m)
    nxt = m.step(row)
    return m, row, nxt


class Cmov32Test(unittest.TestCase):
    def test_false_condition_preserves_full_register(self):
        # 0f 44 c1 : cmove eax, ecx -- ZF=0, not taken
        for mod in MODULES:
            with self.subTest(mod=mod.__name__):
                m, row, nxt = run(mod, bytes.fromhex('0f44c1'), zf=False)
                self.assertEqual(row.op, 'cmov')
                self.assertEqual(nxt, CODE + 3)
                self.assertEqual(m.regs[mod.RAX], DEST)
                self.assertEqual(m.regs[mod.RCX], SRC)

    def test_true_condition_zero_extends(self):
        # 0f 44 c1 : cmove eax, ecx -- ZF=1, taken
        for mod in MODULES:
            with self.subTest(mod=mod.__name__):
                m, row, nxt = run(mod, bytes.fromhex('0f44c1'), zf=True)
                self.assertEqual(m.regs[mod.RAX], SRC & 0xFFFFFFFF)

    def test_false_condition_16bit_preserves(self):
        # 66 0f 44 c1 : cmove ax, cx -- ZF=0, not taken
        for mod in MODULES:
            with self.subTest(mod=mod.__name__):
                m, row, nxt = run(mod, bytes.fromhex('660f44c1'), zf=False)
                self.assertEqual(m.regs[mod.RAX], DEST)

    def test_true_condition_16bit_keeps_upper(self):
        # 66 0f 44 c1 : cmove ax, cx -- ZF=1, taken
        for mod in MODULES:
            with self.subTest(mod=mod.__name__):
                m, row, nxt = run(mod, bytes.fromhex('660f44c1'), zf=True)
                self.assertEqual(m.regs[mod.RAX],
                                 (DEST & ~0xFFFF) | (SRC & 0xFFFF))

    def test_64bit_both_ways(self):
        # 48 0f 44 c1 : cmove rax, rcx
        for mod in MODULES:
            with self.subTest(mod=mod.__name__):
                m, _, _ = run(mod, bytes.fromhex('480f44c1'), zf=False)
                self.assertEqual(m.regs[mod.RAX], DEST)
                m, _, _ = run(mod, bytes.fromhex('480f44c1'), zf=True)
                self.assertEqual(m.regs[mod.RAX], SRC)

    def test_false_condition_unmapped_memory_source(self):
        # 0f 44 08 : cmove ecx, dword [rax] -- ZF=0, RAX unmapped.
        # Hardware does not touch the source: no halt, RCX untouched,
        # execution advances.
        def setup(mod, m):
            m.regs[mod.RAX] = 0x12345000
            m.regs[mod.RCX] = DEST

        for mod in MODULES:
            with self.subTest(mod=mod.__name__):
                m, row, nxt = run(mod, bytes.fromhex('0f4408'), zf=False,
                                  setup=setup)
                self.assertEqual(row.op, 'cmov')
                self.assertEqual(nxt, CODE + 3)
                self.assertEqual(m.regs[mod.RCX], DEST)

    def test_true_condition_memory_source(self):
        # 0f 44 08 : cmove ecx, dword [rax] -- ZF=1, RAX in the heap.
        def setup(mod, m):
            m.regs[mod.RAX] = mod.HEAP_BASE + 0x40
            m.regs[mod.RCX] = DEST
            m.memory.write(mod.HEAP_BASE + 0x40, 4, SRC & 0xFFFFFFFF)

        for mod in MODULES:
            with self.subTest(mod=mod.__name__):
                m, row, nxt = run(mod, bytes.fromhex('0f4408'), zf=True,
                                  setup=setup)
                self.assertEqual(nxt, CODE + 3)
                self.assertEqual(m.regs[mod.RCX], SRC & 0xFFFFFFFF)

    def test_all_condition_codes_both_ways(self):
        # 0f 40+cc c1 : cmovcc eax, ecx for every cc, under three flag
        # combinations; expected truth from the architectural cc table,
        # not from condition() itself. A false cc preserves the full
        # 64-bit destination, a true cc zero-extends the 32-bit source.
        def truth(cc, f):
            return (f['of'], not f['of'], f['cf'], not f['cf'],
                    f['zf'], not f['zf'], f['cf'] or f['zf'],
                    not (f['cf'] or f['zf']), f['sf'], not f['sf'],
                    f['pf'], not f['pf'], f['sf'] != f['of'],
                    f['sf'] == f['of'], f['zf'] or f['sf'] != f['of'],
                    not f['zf'] and f['sf'] == f['of'])[cc]
        flag_sets = (
            dict(cf=False, zf=False, sf=False, of=False, pf=False),
            dict(cf=True, zf=True, sf=True, of=True, pf=True),
            dict(cf=True, zf=False, sf=True, of=False, pf=False),
        )
        for mod in MODULES:
            for flags in flag_sets:
                for cc in range(16):
                    def setup(mod, m, flags=flags):
                        for name, value in flags.items():
                            setattr(m, name, value)
                    with self.subTest(mod=mod.__name__, cc=cc, flags=flags):
                        m, row, nxt = run(mod, bytes([0x0F, 0x40 + cc, 0xC1]),
                                          zf=flags['zf'], setup=setup)
                        self.assertEqual(row.op, 'cmov')
                        self.assertEqual(row.cc, cc)
                        self.assertEqual(nxt, CODE + 3)
                        want = SRC & 0xFFFFFFFF if truth(cc, flags) else DEST
                        self.assertEqual(m.regs[mod.RAX], want)
                        self.assertEqual(m.regs[mod.RCX], SRC)

    def test_undefined_flag_raises_before_touching_operands(self):
        # The guard order is deliberate: condition() is evaluated before
        # the source is read or the destination written, so a flag whose
        # truth value is undefined raises instead of silently treating
        # the CMOV as not-taken, and the destination is left untouched.
        class Undefined:
            def __bool__(self):
                raise RuntimeError('undefined flag')

        def setup(mod, m):
            m.cf = m.sf = m.of = m.pf = False
            m.zf = Undefined()

        for mod in MODULES:
            with self.subTest(mod=mod.__name__):
                row = mod.decode(
                    lambda v, n: (bytes.fromhex('0f44c1') + b'\x90' * 16)[:n],
                    CODE)
                m = mod.Machine(Image(bytes.fromhex('0f44c1'),
                                      mod.EvidenceError))
                m.regs[mod.RAX] = DEST
                m.regs[mod.RCX] = SRC
                setup(mod, m)
                with self.assertRaises(RuntimeError):
                    m.step(row)
                self.assertEqual(m.regs[mod.RAX], DEST)
                self.assertEqual(m.regs[mod.RCX], SRC)


if __name__ == '__main__':
    unittest.main()
