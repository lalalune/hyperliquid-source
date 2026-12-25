#!/usr/bin/env python3
"""LODS/STOS (AA-AD) and CLD/STD (FC/FD) in the hash-quorum/hip3-limits
#115 emulators.

Both decoders refused every string-op form ('unsupported opcode
0xaa'..'0xad', '0xfc', '0xfd') and kept no DF flag, although
LODS/STOS are plain accumulator transfers through RSI/RDI whose step
direction DF selects: byte/word forms keep the accumulator's upper
bits, the dword form zero-extends, REX.W makes the quadword form,
and none of them touches ZF/CF.  A REP prefix would need the RCX
loop and stays refused.
"""
import importlib.util
import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]

for _name in ('elf_index', 'fde_extents'):
    sys.modules.setdefault(_name, types.ModuleType(_name))


def _load(name):
    spec = importlib.util.spec_from_file_location(
        name, ROOT / 'tools' / (name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


HASH = _load('hash_quorum_state_wire_115')
LIMITS = _load('hip3_limits_schema_codec_115')
MODULES = (HASH, LIMITS)

ENTRY = 0x1000
SCRATCH = 0x1000_1000


class FakeImage:
    def __init__(self, code):
        self.code = code
        self.cache = {}
        self.reloc = {}

    def read(self, va, n):
        chunk = self.code[va - ENTRY:va - ENTRY + n]
        return chunk + b'\xcc' * (n - len(chunk))


def run(module, code, regs=None, mem=None, zf=False, cf=False):
    machine = module.Machine(FakeImage(code + b'\xc3'), {})
    for reg, value in (regs or {}).items():
        machine.regs[reg] = value
    for addr, (value, n) in (mem or {}).items():
        machine.store(addr, value, n)
    machine.zf, machine.cf = zf, cf
    machine.run(ENTRY)
    return machine


class LodsStosTest(unittest.TestCase):
    def test_lodsb_keeps_upper_bits_and_steps_rsi(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = run(module, b'\xac',
                        {0: 0x1122334455667788, 6: SCRATCH},
                        {SCRATCH: (0x5a, 1)})
                self.assertEqual(m.regs[0], 0x112233445566775a)
                self.assertEqual(m.regs[6], SCRATCH + 1)

    def test_lodsd_zero_extends(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = run(module, b'\xad',
                        {0: 0x1122334455667788, 6: SCRATCH},
                        {SCRATCH: (0xa1b2c3d4, 4)})
                self.assertEqual(m.regs[0], 0xa1b2c3d4)
                self.assertEqual(m.regs[6], SCRATCH + 4)

    def test_lodsq_rex_w_and_lodsw_opsize16(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = run(module, b'\x48\xad', {6: SCRATCH},
                        {SCRATCH: (0x0123456789abcdef, 8)})
                self.assertEqual(m.regs[0], 0x0123456789abcdef)
                self.assertEqual(m.regs[6], SCRATCH + 8)
                m = run(module, b'\x66\xad',
                        {0: 0x1122334455667788, 6: SCRATCH},
                        {SCRATCH: (0xbeef, 2)})
                self.assertEqual(m.regs[0], 0x112233445566beef)
                self.assertEqual(m.regs[6], SCRATCH + 2)

    def test_stosb_stosd_stosq_store_accumulator(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = run(module, b'\xaa',
                        {0: 0x1122334455667788, 7: SCRATCH})
                self.assertEqual(m.load(SCRATCH, 1), 0x88)
                self.assertEqual(m.regs[7], SCRATCH + 1)
                m = run(module, b'\xab',
                        {0: 0x1122334455667788, 7: SCRATCH})
                self.assertEqual(m.load(SCRATCH, 4), 0x55667788)
                self.assertEqual(m.regs[7], SCRATCH + 4)
                m = run(module, b'\x48\xab',
                        {0: 0x0123456789abcdef, 7: SCRATCH})
                self.assertEqual(m.load(SCRATCH, 8), 0x0123456789abcdef)
                self.assertEqual(m.regs[7], SCRATCH + 8)
                m = run(module, b'\x66\xab',
                        {0: 0x1122334455667788, 7: SCRATCH})
                self.assertEqual(m.load(SCRATCH, 2), 0x7788)
                self.assertEqual(m.regs[7], SCRATCH + 2)

    def test_std_steps_backwards_and_cld_restores_forward(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = run(module, b'\xfd\xac', {6: SCRATCH + 4},
                        {SCRATCH + 4: (0x7e, 1)})
                self.assertEqual(m.regs[0] & 0xff, 0x7e)
                self.assertEqual(m.regs[6], SCRATCH + 3)
                self.assertTrue(m.df)
                m = run(module, b'\xfd\x48\xab',
                        {0: 0x0123456789abcdef, 7: SCRATCH + 8})
                self.assertEqual(m.load(SCRATCH + 8, 8),
                                 0x0123456789abcdef)
                self.assertEqual(m.regs[7], SCRATCH)
                m = run(module, b'\xfd\xfc\xac', {6: SCRATCH},
                        {SCRATCH: (0x41, 1)})
                self.assertEqual(m.regs[6], SCRATCH + 1)
                self.assertFalse(m.df)

    def test_flags_preserved_and_rep_prefix_refused(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = run(module, b'\xac', {6: SCRATCH},
                        {SCRATCH: (0x00, 1)}, zf=True, cf=True)
                self.assertTrue(m.zf)
                self.assertTrue(m.cf)
                with self.assertRaises(module.Reject):
                    run(module, b'\xf2\xaa', {7: SCRATCH})
                with self.assertRaises(module.Reject):
                    run(module, b'\xf3\xaa', {7: SCRATCH})

    def test_decode_op_size_length(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                ins = module.decode(FakeImage(b'\x48\xad'), ENTRY)
                self.assertEqual((ins.op, ins.size, ins.length),
                                 ('lods', 8, 2))
                ins = module.decode(FakeImage(b'\xaa'), ENTRY)
                self.assertEqual((ins.op, ins.size, ins.length),
                                 ('stos', 1, 1))
                ins = module.decode(FakeImage(b'\xfd'), ENTRY)
                self.assertEqual((ins.op, ins.length), ('std', 1))


if __name__ == '__main__':
    unittest.main()
