#!/usr/bin/env python3
"""PADDB 66 0F FC in the re010 Content value-reader / tagged-visitor interpreters (#115).

Both own decoders refused 66 0f fc although the node #115 MessagePack
`deserialize_any` value reader (0x17fb290/0x2f7f5e0/0x47d2470, with
its ext/bytes visitors) and the internally tagged Action content
visitor (visit_map 0x1fb1750/0x3952ed0/0x5687260, visit_seq
0x1fb1d20/0x39535e0/0x5687730) run in interpreters that already
model 16-byte xmm operands.  PADDB adds the sixteen byte lanes
independently with wraparound, touches no flags, and its memory
operand must be 16-byte aligned; the bare MMX form and the
f2/f3-prefixed forms stay refused.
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


MODULES = [load('re010_content_value_reader_115'), load('re010_tagged_content_visitor_115')]
A = bytes([0xFF, 0x80, 0x01, 0x7F] + list(range(4, 16)))
B = bytes([0x01, 0x80, 0xFF, 0x02] + [0x10] * 12)
WANT = bytes((x + y) & 0xFF for x, y in zip(A, B))


class FakeImage:
    def __init__(self, code=b''):
        self.code = bytes(code)

    def read(self, va, n):
        return (self.code + b'\x90' * 16)[:n]


def machine(mod):
    m = mod.Machine.__new__(mod.Machine)
    m.img = FakeImage()
    m.inp = b''
    m.out = bytearray(64)
    m.out[:16] = B
    m.des = bytearray(0x28)
    m.vis = bytearray(0x28)
    m.acc = bytearray(0x28)
    m.stack = bytearray(0x200)
    m.heap = []
    m.r = [0] * 16
    m.r[0] = mod.OUT_BASE
    m.x = [bytes(16)] * 16
    m.x[1] = A
    m.x[2] = B
    m.flags = dict(z=0, c=0, s=0, o=0, p=0)
    return m


def step(mod, m, hexcode):
    ins = mod.decode(FakeImage(bytes.fromhex(hexcode)), 0x1000)
    return m.step(ins, 0x1000 + ins.size)


class PaddbTest(unittest.TestCase):
    def test_register_form_wraps_per_byte_lane(self):
        for mod in MODULES:
            with self.subTest(mod=mod.__name__):
                m = machine(mod)
                step(mod, m, '660ffcca')      # paddb xmm1, xmm2
                self.assertEqual(m.x[1], WANT)
                self.assertEqual(m.flags, dict(z=0, c=0, s=0, o=0, p=0))

    def test_memory_form_and_rex_r(self):
        for mod in MODULES:
            with self.subTest(mod=mod.__name__):
                m = machine(mod)
                step(mod, m, '660ffc08')      # paddb xmm1, [rax]
                self.assertEqual(m.x[1], WANT)
                m.x[9] = A
                step(mod, m, '66440ffcca')    # paddb xmm9, xmm2
                self.assertEqual(m.x[9], WANT)

    def test_unaligned_memory_operand_faults(self):
        for mod in MODULES:
            with self.subTest(mod=mod.__name__):
                with self.assertRaises(mod.Fault):
                    step(mod, machine(mod), '660ffc4801')  # paddb xmm1, [rax+1]

    def test_decode_names_and_refusals(self):
        for mod in MODULES:
            ins = mod.decode(FakeImage(bytes.fromhex('660ffcca')), 0x1000)
            self.assertEqual((ins.op, ins.size), ('paddb', 4))
            for hexcode in ('0ffcca', 'f30ffcca', 'f20ffcca',
                            '66f30ffcca', 'f3660ffcca'):
                with self.subTest(mod=mod.__name__, code=hexcode):
                    with self.assertRaises(mod.Fault):
                        mod.decode(FakeImage(bytes.fromhex(hexcode)), 0x1000)


if __name__ == '__main__':
    unittest.main()
