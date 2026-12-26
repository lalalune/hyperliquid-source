#!/usr/bin/env python3
"""MOVNTI (0F C3 /r) in the dex-registry container/entry #115 tools.

Both emulators refused MOVNTI at decode time ('unsupported opcode
0xfc3') although they model the surrounding general-register stores.
MOVNTI stores r32 (r64 with REX.W) to memory only, with no flag
effect; a 66 or F3 prefix and a register destination (mod=3) are
#UD (encodings checked with objdump, store widths verified on local
x86-64 hardware: the dword form leaves the upper half untouched).
"""
import importlib.util
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
ENTRY = 0x1000
SCRATCH = 0x2000_0000
VALUE = 0x1122334455667788


def _load(name):
    spec = importlib.util.spec_from_file_location(
        name, ROOT / 'tools' / (name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


MODULES = (_load('dex_registry_container_writers_115'),
           _load('dex_registry_entry_stages_115'))


class _Image:
    def __init__(self, code):
        self.code = code
        self.cache = {}
        self.reloc = {}

    def read(self, va, n):
        return self.code[va - ENTRY:va - ENTRY + n].ljust(n, b'\x90')


def run(module, code, regs):
    mach = module.Machine(_Image(code + b'\xc3'), set(), {}, {}, set())
    for r, v in regs.items():
        mach.regs[r] = v
    mach.poke(SCRATCH, b'\xaa' * 8)
    mach.cf = mach.zf = True
    mach.run(ENTRY)
    return mach


class MovntiDexRegistryTest(unittest.TestCase):
    def test_dword_store_leaves_upper_half_and_flags(self):
        for m in MODULES:
            with self.subTest(m=m.__name__):
                # movnti [rcx], eax (0f c3 01)
                mach = run(m, bytes.fromhex('0fc301'),
                           {0: VALUE, 1: SCRATCH})
                self.assertEqual(mach.peek(SCRATCH, 8),
                                 bytes.fromhex('88776655aaaaaaaa'))
                self.assertEqual(mach.regs[0], VALUE)
                self.assertTrue(mach.cf)
                self.assertTrue(mach.zf)

    def test_qword_and_rex_forms(self):
        for m in MODULES:
            with self.subTest(m=m.__name__):
                # movnti [rcx], rax (48 0f c3 01)
                mach = run(m, bytes.fromhex('480fc301'),
                           {0: VALUE, 1: SCRATCH})
                self.assertEqual(mach.peek(SCRATCH, 8),
                                 VALUE.to_bytes(8, 'little'))
                # REX.R source: movnti [rcx], r8d (44 0f c3 01)
                mach = run(m, bytes.fromhex('440fc301'),
                           {8: VALUE, 1: SCRATCH})
                self.assertEqual(mach.peek(SCRATCH, 8),
                                 bytes.fromhex('88776655aaaaaaaa'))
                # REX.B base: movnti [r8], ecx (41 0f c3 08)
                mach = run(m, bytes.fromhex('410fc308'),
                           {1: VALUE, 8: SCRATCH})
                self.assertEqual(mach.peek(SCRATCH, 8),
                                 bytes.fromhex('88776655aaaaaaaa'))
                # Displacement: movnti [rcx+8], eax (0f c3 41 08)
                mach = run(m, bytes.fromhex('0fc34108'),
                           {0: VALUE, 1: SCRATCH - 8})
                self.assertEqual(mach.peek(SCRATCH, 4),
                                 bytes.fromhex('88776655'))

    def test_invalid_forms_stay_refused(self):
        for m in MODULES:
            with self.subTest(m=m.__name__):
                # 66 / F2 / F3 prefixes and a register destination
                # are #UD.
                for hx in ('660fc301', 'f20fc301', 'f30fc301', '0fc3c1'):
                    with self.assertRaises(m.Reject):
                        m.decode(_Image(bytes.fromhex(hx)), ENTRY)

    def test_control_mov_store_unchanged(self):
        for m in MODULES:
            with self.subTest(m=m.__name__):
                # mov [rcx], eax (89 01)
                mach = run(m, bytes.fromhex('8901'),
                           {0: VALUE, 1: SCRATCH})
                self.assertEqual(mach.peek(SCRATCH, 8),
                                 bytes.fromhex('88776655aaaaaaaa'))


if __name__ == '__main__':
    unittest.main()
