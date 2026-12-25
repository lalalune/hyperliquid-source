#!/usr/bin/env python3
"""Standalone tests: mandatory-prefix order for 0f 6f and 66h branch forms.

f3 66 0f 6f is movdqa (16-byte aligned, #GP on unaligned), 66 f3 0f 6f is
movdqu (unaligned allowed) and bare 66 0f 6f is movdqa.  Both decoders used
to keep only two prefix booleans and run every 0f 6f form as an unaligned
load, and both silently ran 66h branch forms (66 c3 retw pops 2 bytes, not
8) with 64-bit semantics.  elf_index/fde_extents are stubbed; no capture is
read.
"""
import importlib.util
import sys
import types
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for name in ('elf_index', 'fde_extents'):
    sys.modules.setdefault(name, types.ModuleType(name))


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'tools' / (name + '.py'))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


MODULES = [load('bridge_event_name_codec_115'),
           load('action_wire_vote_weight_writer_115')]
VA = 0x1000
SCRATCH = 0x1000_0000


class Image:
    def __init__(self, code):
        self.code = code + b'\xcc' * 32
        self.cache = {}

    def read(self, va, n):
        off = va - VA
        if off < 0 or off + n > len(self.code):
            raise ValueError('read outside fake image')
        return self.code[off:off + n]


def run_load(mod, code, addr):
    """Run one 0f 6f load from [rax] followed by ret; return xmm0."""
    m = mod.Machine(Image(code + b'\xc3'), {})
    for k in range(32):
        m.mem[SCRATCH + k] = k + 1
    m.regs[0] = addr
    m.run(VA)
    return m.xmm[0]


class MovdqaPrefixOrder(unittest.TestCase):
    def test_f3_66_is_movdqa_aligned_only(self):
        for mod in MODULES:
            with self.assertRaises(mod.Reject):
                run_load(mod, b'\xf3\x66\x0f\x6f\x00', SCRATCH + 1)
            got = run_load(mod, b'\xf3\x66\x0f\x6f\x00', SCRATCH)
            self.assertEqual(got, int.from_bytes(bytes(range(1, 17)), 'little'))

    def test_66_f3_is_movdqu_unaligned_ok(self):
        for mod in MODULES:
            got = run_load(mod, b'\x66\xf3\x0f\x6f\x00', SCRATCH + 1)
            self.assertEqual(got, int.from_bytes(bytes(range(2, 18)), 'little'))

    def test_bare_66_is_movdqa(self):
        for mod in MODULES:
            with self.assertRaises(mod.Reject):
                run_load(mod, b'\x66\x0f\x6f\x00', SCRATCH + 8)
            got = run_load(mod, b'\x66\x0f\x6f\x00', SCRATCH)
            self.assertEqual(got, int.from_bytes(bytes(range(1, 17)), 'little'))


class Branch66(unittest.TestCase):
    BAD = (b'\x66\xc3',                    # retw
           b'\x66\x74\x00',                # jcc rel8
           b'\x66\x0f\x84\x00\x00\x00\x00',  # jcc rel32
           b'\x66\xe8\x00\x00\x00\x00',    # call rel32
           b'\x66\xe9\x00\x00\x00\x00',    # jmp rel32
           b'\x66\xff\xe0',                # jmp rax
           b'\x66\xff\x15\x00\x00\x00\x00')  # call [rip+0]
    GOOD = (b'\xc3', b'\x74\x00', b'\x0f\x84\x00\x00\x00\x00',
            b'\xe8\x00\x00\x00\x00', b'\xff\xe0', b'\x66\x50', b'\x66\x58')

    def test_66h_branch_forms_rejected(self):
        for mod in MODULES:
            for code in self.BAD:
                with self.assertRaises(mod.Reject, msg=(mod.__name__, code.hex())):
                    mod.decode(Image(code), VA)

    def test_controls_still_decode(self):
        for mod in MODULES:
            for code in self.GOOD:
                ins = mod.decode(Image(code), VA)
                self.assertEqual(ins.length, len(code), (mod.__name__, code.hex()))


if __name__ == '__main__':
    unittest.main()
