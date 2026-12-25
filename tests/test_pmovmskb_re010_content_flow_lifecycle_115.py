#!/usr/bin/env python3
"""Standalone tests: PMOVMSKB 66 0F D7 in the re010 Content interpreters.

Both own decoders modelled MOVUPS/MOVAPS xmm loads and stores but rejected
66 0f d7 (pmovmskb r32/r64, xmm) as an unsupported 0f opcode, so a node #115
Content deserializer copy using the byte-sign mask could not be interpreted.
The fix decodes the register-source form and writes bit i of the destination
from the sign bit of byte i of the source xmm; REX.W widens the destination
to 64 bits, otherwise the 32-bit write zero-extends.  The bare MMX form
(0f d7), the f3 form and a memory source stay refused, and flags are
untouched.  elf_index/fde_extents are stubbed; no capture is read.
"""
import importlib.util
import sys
import types
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for name in ('elf_index', 'fde_extents'):
    stub = types.ModuleType(name)
    stub.sections = lambda data: []
    stub.eh_frame_records = lambda data: []
    stub.uleb = lambda *args: 0
    sys.modules.setdefault(name, stub)


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'tools' / (name + '.py'))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


MODULES = [(load('re010_content_flow_115'), 'Machine'),
           (load('re010_content_lifecycle_115'), 'World')]
VA = 0x1000


class Image:
    def __init__(self, code):
        self.code = code + b'\xcc' * 32

    def read(self, va, n):
        off = va - VA
        if off < 0 or off + n > len(self.code):
            raise ValueError('read outside fake image')
        return self.code[off:off + n]


def run(mod, cls_name, code, xmm):
    """Decode and step one instruction; return (ins, machine)."""
    ins = mod.decode(Image(code), VA)
    m = getattr(mod, cls_name).__new__(getattr(mod, cls_name))
    m.r = [0xdead_0000_0000_0000 + n for n in range(16)]
    m.x = [bytes(16)] * 16
    m.x[ins.b] = xmm
    m.flags = dict(z=1, c=1, s=0, o=0, p=1)
    m.step(ins, VA + ins.size)
    return ins, m


class Pmovmskb(unittest.TestCase):
    XMM = bytes([0x80, 0x7f, 0xff, 0x00, 0x81, 0x01, 0xfe, 0x40,
                 0x00, 0x80, 0x7f, 0xff, 0x10, 0x90, 0x60, 0xe0])
    MASK = 0b1010_1010_0101_0101

    def test_register_form_mask_and_zero_extend(self):
        for mod, cls in MODULES:
            # 66 0f d7 c1 = pmovmskb eax, xmm1
            ins, m = run(mod, cls, bytes.fromhex('660fd7c1'), self.XMM)
            self.assertEqual((ins.op, ins.size, ins.w), ('pmovmskb', 4, 32))
            self.assertEqual(m.r[0], self.MASK)
            self.assertEqual(m.flags, dict(z=1, c=1, s=0, o=0, p=1))

    def test_rex_w_and_rex_b_source(self):
        for mod, cls in MODULES:
            # 66 4d 0f d7 d9 = pmovmskb r11, xmm9 (REX.W + REX.R + REX.B)
            ins, m = run(mod, cls, bytes.fromhex('664d0fd7d9'), self.XMM)
            self.assertEqual((ins.size, ins.w, ins.b), (5, 64, 9))
            self.assertEqual(m.r[11], self.MASK)

    def test_all_signs_and_no_signs(self):
        for mod, cls in MODULES:
            _, m = run(mod, cls, bytes.fromhex('660fd7c1'), b'\x80' * 16)
            self.assertEqual(m.r[0], 0xffff)
            _, m = run(mod, cls, bytes.fromhex('660fd7c1'), b'\x7f' * 16)
            self.assertEqual(m.r[0], 0)

    def test_refusals(self):
        for mod, _cls in MODULES:
            for code in (bytes.fromhex('0fd7c1'),      # bare MMX form
                         bytes.fromhex('f30fd7c1'),    # f3 form
                         bytes.fromhex('66f30fd7c1'),  # 66 + f3
                         bytes.fromhex('660fd700')):   # memory source [rax]
                with self.assertRaises(mod.Fault, msg=(mod.__name__, code.hex())):
                    mod.decode(Image(code), VA)


if __name__ == '__main__':
    unittest.main()
