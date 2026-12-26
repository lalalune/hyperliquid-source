#!/usr/bin/env python3
"""MOVDQA/MOVDQU 0F 6F/7F in the re010 Action identifier interpreters (#115).

Both decoders modelled the unaligned 0f 10/11 MOVUPS pair but refused the
whole 0f 6f/7f pair, although the node #115 MessagePack Action variant
identifier decoder and its numeric identifier dispatcher copy 16-byte blocks
with these forms.  66h is MOVDQA (memory operand 16-byte aligned), f3 is
MOVDQU (unaligned); the bare MMX MOVQ form stays refused.
"""
import importlib.util
import sys
import types
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for _name, _attrs in (('elf_index', ('sections',)),
                      ('fde_extents', ('eh_frame_records', 'uleb'))):
    _mod = types.ModuleType(_name)
    for _attr in _attrs:
        setattr(_mod, _attr, lambda *a, **k: None)
    sys.modules.setdefault(_name, _mod)


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'tools' / (name + '.py'))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


MODULES = [load('re010_action_msgpack_identifier_115'),
           load('re010_action_msgpack_number_identifier_115')]
VALUE = bytes(range(16))


class FakeImage:
    def __init__(self, code):
        self.code = bytes(code)

    def read(self, va, n):
        return (self.code + b'\x90' * 16)[:n]


def machine(mod):
    m = mod.Machine.__new__(mod.Machine)
    m.img = FakeImage(b'')
    m.inp = b''
    m.out = bytearray(64)
    m.out[:16] = VALUE
    m.des = bytearray(0x28)
    m.stack = bytearray(0x200)
    m.r = [0] * 16
    m.r[0] = mod.OUT_BASE
    m.x = [bytes(16)] * 16
    m.flags = dict(z=0, c=0, s=0, o=0, p=0)
    return m


def step(mod, m, hexcode):
    ins = mod.decode(FakeImage(bytes.fromhex(hexcode)), 0x1000)
    return m.step(ins, 0x1000 + ins.size)


class MovdqaMovdquTest(unittest.TestCase):
    def test_load_store_and_unaligned_movdqu(self):
        for mod in MODULES:
            with self.subTest(mod=mod.__name__):
                m = machine(mod)
                step(mod, m, '660f6f08')       # movdqa xmm1, [rax]
                self.assertEqual(m.x[1], VALUE)
                step(mod, m, '660f7f4810')     # movdqa [rax+16], xmm1
                self.assertEqual(bytes(m.out[16:32]), VALUE)
                step(mod, m, 'f30f7f4811')     # movdqu [rax+17], xmm1
                self.assertEqual(bytes(m.out[17:33]), VALUE)
                step(mod, m, 'f30f6f4811')     # movdqu xmm1, [rax+17]
                self.assertEqual(m.x[1], VALUE)
                step(mod, m, '660f6fd1')       # movdqa xmm2, xmm1
                self.assertEqual(m.x[2], VALUE)
                step(mod, m, '660f7fda')       # movdqa xmm2, xmm3 (store reg form)
                self.assertEqual(m.x[2], bytes(16))

    def test_rex_r_extends_xmm_reg(self):
        for mod in MODULES:
            with self.subTest(mod=mod.__name__):
                m = machine(mod)
                m.x[0] = VALUE
                step(mod, m, '66440f6fc8')     # movdqa xmm9, xmm0
                self.assertEqual(m.x[9], VALUE)

    def test_unaligned_movdqa_faults(self):
        for hexcode in ('660f6f4801', '660f7f4801'):
            for mod in MODULES:
                with self.subTest(mod=mod.__name__, code=hexcode):
                    with self.assertRaises(mod.Fault):
                        step(mod, machine(mod), hexcode)

    def test_decode_names_and_refusals(self):
        cases = {'660f6f08': 'xload_a', '660f7f08': 'xstore_a',
                 'f30f6f08': 'xload', 'f30f7f08': 'xstore'}
        for mod in MODULES:
            for hexcode, op in cases.items():
                ins = mod.decode(FakeImage(bytes.fromhex(hexcode)), 0x1000)
                self.assertEqual((ins.op, ins.size), (op, 4))
            # f2 refusal pinned per module, including f2 beside the
            # 66h/f3 mandatory prefix (explicit repne guard, both copies).
            for hexcode in ('0f6fc8', '0f7fc8', '66f30f6fc8', 'f3660f7fc8',
                            'f20f6fc8', 'f20f7fc8', '66f20f6fc8', 'f2660f7fc8',
                            'f3f20f6fc8', 'f2f30f7fc8'):
                with self.subTest(mod=mod.__name__, code=hexcode):
                    with self.assertRaises(mod.Fault):
                        mod.decode(FakeImage(bytes.fromhex(hexcode)), 0x1000)

    def test_f2_refused_at_two_byte_dispatch_identifier(self):
        # Identifier copy models no F2 form: F2 must be refused for every
        # two-byte opcode, not only 10/11/6f/7f (F2 0F B6/C8 are #UD).
        mod = MODULES[0]
        for hexcode in ('f20fb6c0', 'f20fb7c0', 'f20fc8',
                        'f20f8400000000', 'f20f0b', 'f20f1008', 'f20f1108'):
            with self.subTest(code=hexcode):
                with self.assertRaises(mod.Fault):
                    mod.decode(FakeImage(bytes.fromhex(hexcode)), 0x1000)
        # Bare forms still decode.
        for hexcode, op in (('0fb6c0', 'movzx'), ('0fc8', 'bswap')):
            ins = mod.decode(FakeImage(bytes.fromhex(hexcode)), 0x1000)
            self.assertEqual(ins.op, op)


if __name__ == '__main__':
    unittest.main()
