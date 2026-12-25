#!/usr/bin/env python3
"""PUNPCKLBW (66 0F 60) in the re007/re015 node #115 x86 interpreters.

Both tools model 16-byte xmm operands (pcmpeqb/pand/pmovmskb) but rejected
66 0F 60 as unmodelled.  Intel semantics: interleave the low eight bytes of
destination and source (destination byte k, then source byte k, into result
bytes 2k and 2k+1), drop both high halves, and leave EFLAGS untouched.  The
bare MMX form and F2/F3-prefixed forms must keep failing closed.
"""
import importlib.util
import sys
import types
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
for _name in ('elf_index', 'fde_extents'):
    try:
        __import__(_name)
    except ImportError:  # standalone checkout without the shared parsers
        _stub = types.ModuleType(_name)
        _stub.sections = lambda data: []
        _stub.eh_frame_records = lambda *a: []
        _stub.fde_extents = lambda *a: []
        sys.modules[_name] = _stub


def load(name):
    spec = importlib.util.spec_from_file_location(name, ROOT / 'tools' / (name + '.py'))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


TOOLS = [load('re007_borrow_lend_codec_115'),
         load('re015_abstraction_kind_codec_115')]
BASE = 0x1000
SCRATCH = 0x2000_0000
DST = bytes(range(0x00, 0x10))
SRC = bytes(range(0x10, 0x20))
EXPECT = bytes(b for k in range(8) for b in (DST[k], SRC[k]))


def machine(mod, code):
    img = object.__new__(mod.Image)
    img.data = bytes(code) + bytes(64)
    img.secs = [{'type': 1, 'address': BASE, 'size': len(img.data), 'offset': 0}]
    img.cache = {}
    return mod.Machine(img, {})


class PunpcklbwTest(unittest.TestCase):
    def run_both(self, code, setup):
        for mod in TOOLS:
            with self.subTest(tool=mod.__name__):
                m = machine(mod, code)
                setup(m)
                m.run(BASE)
                yield m

    def test_register_source_interleaves_low_bytes_and_keeps_flags(self):
        def setup(m):
            m.xmm[0] = int.from_bytes(DST, 'little')
            m.xmm[1] = int.from_bytes(SRC, 'little')
            m.zf = m.cf = True
            if hasattr(m, 'sf'):
                m.sf = m.of = True
        for m in self.run_both(bytes.fromhex('660f60c1c3'), setup):  # punpcklbw xmm0, xmm1; ret
            self.assertEqual(m.xmm[0].to_bytes(16, 'little'), EXPECT)
            self.assertEqual(m.xmm[1].to_bytes(16, 'little'), SRC)
            self.assertTrue(m.zf and m.cf)
            if hasattr(m, 'sf'):
                self.assertTrue(m.sf and m.of)

    def test_memory_source(self):
        def setup(m):
            m.xmm[0] = int.from_bytes(DST, 'little')
            m.regs[0] = SCRATCH
            m.store(SCRATCH, int.from_bytes(SRC, 'little'), 16)
        for m in self.run_both(bytes.fromhex('660f6000c3'), setup):  # punpcklbw xmm0, [rax]; ret
            self.assertEqual(m.xmm[0].to_bytes(16, 'little'), EXPECT)

    def test_rex_extended_registers(self):
        def setup(m):
            m.xmm[9] = int.from_bytes(DST, 'little')
            m.xmm[10] = int.from_bytes(SRC, 'little')
        # 66 45 0f 60 ca: punpcklbw xmm9, xmm10 (REX.R + REX.B); ret
        for m in self.run_both(bytes.fromhex('66450f60cac3'), setup):
            self.assertEqual(m.xmm[9].to_bytes(16, 'little'), EXPECT)
            self.assertEqual(m.xmm[10].to_bytes(16, 'little'), SRC)

    def test_self_operand_duplicates_low_bytes(self):
        def setup(m):
            m.xmm[0] = int.from_bytes(DST, 'little')
        expect = bytes(b for k in range(8) for b in (DST[k], DST[k]))
        for m in self.run_both(bytes.fromhex('660f60c0c3'), setup):  # punpcklbw xmm0, xmm0; ret
            self.assertEqual(m.xmm[0].to_bytes(16, 'little'), expect)

    def test_non_66_forms_fail_closed(self):
        for code in ('0f60c1c3',        # bare MMX punpcklbw mm0, mm1
                     'f3660f60c1c3',    # F3-prefixed
                     '66f30f60c1c3',    # 66 F3-prefixed
                     'f2660f60c1c3'):   # F2-prefixed
            for mod in TOOLS:
                with self.subTest(tool=mod.__name__, code=code):
                    m = machine(mod, bytes.fromhex(code))
                    with self.assertRaises(mod.Reject):
                        m.run(BASE)


if __name__ == '__main__':
    unittest.main()
