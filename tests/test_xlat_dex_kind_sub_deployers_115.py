#!/usr/bin/env python3
"""XLAT (0xD7) in the dex-kind / sub-deployers #115 tools.

Both emulators refused XLAT at decode time ('unsupported opcode
0xd7') although they model byte loads and RBX-based addressing.
XLAT replaces AL with the byte at RBX + zero-extended AL; the 66h
and REX prefixes are ignored, flags are unchanged, and the rest
of RAX is preserved.
"""
import importlib.util
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
ENTRY = 0x1000
TABLE = 0x2000_0000


def _load(name):
    spec = importlib.util.spec_from_file_location(
        name, ROOT / 'tools' / (name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


MODULES = (_load('dex_kind_state_codec_115'),
           _load('dex_registry_sub_deployers_115'))


class _Image:
    def __init__(self, code):
        self.code = code
        self.cache = {}
        self.reloc = {}

    def read(self, va, n):
        return self.code[va - ENTRY:va - ENTRY + n].ljust(n, b'\x90')


def run(module, code, regs=None, table=None):
    image = _Image(code + b'\xc3')
    try:
        mach = module.Machine(image, {})
    except TypeError:
        mach = module.Machine(image, set(), {}, {}, set())
    for r, v in (regs or {}).items():
        mach.regs[r] = v
    for off, b in (table or {}).items():
        mach.mem[TABLE + off] = b
    mach.cf = mach.zf = True
    mach.run(ENTRY)
    return mach


class XlatDexKindSubDeployersTest(unittest.TestCase):
    def test_table_lookup_preserves_upper_rax_and_flags(self):
        for m in MODULES:
            with self.subTest(m=m.__name__):
                mach = run(m, bytes.fromhex('d7'),
                           regs={0: 0xDEADBEEFCAFEF005, 3: TABLE},
                           table={5: 0x42, 0: 0x99})
                self.assertEqual(mach.regs[0], 0xDEADBEEFCAFEF042)
                self.assertEqual(mach.regs[3], TABLE)
                self.assertTrue(mach.cf)
                self.assertTrue(mach.zf)

    def test_index_is_al_only_and_prefixes_ignored(self):
        for m in MODULES:
            with self.subTest(m=m.__name__):
                # AH bits must not enter the index; 66h/REX.W forms
                # are the same one-byte table lookup.
                for hx in ('d7', '66d7', '48d7', '6648d7'):
                    mach = run(m, bytes.fromhex(hx),
                               regs={0: 0x1234FF02, 3: TABLE},
                               table={2: 0x7E, 0x102: 0x11})
                    self.assertEqual(mach.regs[0], 0x1234FF7E, hx)
                # Index 255 reaches the last table byte.
                mach = run(m, bytes.fromhex('d7'),
                           regs={0: 0xFF, 3: TABLE}, table={255: 0xA5})
                self.assertEqual(mach.regs[0], 0xA5)

    def test_control_movzx_unchanged(self):
        for m in MODULES:
            with self.subTest(m=m.__name__):
                mach = run(m, bytes.fromhex('0fb6c1'), regs={1: 0x1234})
                self.assertEqual(mach.regs[0], 0x34)


if __name__ == '__main__':
    unittest.main()
