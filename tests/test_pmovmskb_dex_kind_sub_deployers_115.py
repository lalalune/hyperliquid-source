#!/usr/bin/env python3
"""PMOVMSKB (66 0F D7 /r) in the dex-kind / sub-deployers #115 tools.

Both emulators refused PMOVMSKB at decode time ('unsupported opcode
0xfd7') although they model XMM registers and the surrounding SSE
forms (MOVUPS/MOVAPS, PADDd, XORPS).  PMOVMSKB moves the sign bit of
each of the 16 bytes of an XMM register into the low 16 bits of a
general register (r32 zero-extended, or r64 with REX.W); the 66
prefix is mandatory, the source is register-only, and flags are
unchanged.
"""
import importlib.util
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
ENTRY = 0x1000
# Sign bits set in bytes 0, 2, 4, 6, 8, 10, 12, 14, 15 -> 0xd555
# (verified on local x86-64 hardware).
BYTES = bytes([0x80, 0x7F, 0xFF, 0x00, 0x81, 0x01, 0xFE, 0x40,
               0xC0, 0x20, 0x9A, 0x55, 0xAA, 0x00, 0xFF, 0x80])
XMM = int.from_bytes(BYTES, 'little')
MASK = 0xD555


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


def run(module, code, regs=None, xmm=None):
    image = _Image(code + b'\xc3')
    try:
        mach = module.Machine(image, {})
    except TypeError:
        mach = module.Machine(image, set(), {}, {}, set())
    for r, v in (regs or {}).items():
        mach.regs[r] = v
    for r, v in (xmm or {}).items():
        mach.xmm[r] = v
    mach.cf = mach.zf = True
    mach.run(ENTRY)
    return mach


class PmovmskbDexKindSubDeployersTest(unittest.TestCase):
    def test_dword_form_zero_extends_and_keeps_flags(self):
        for m in MODULES:
            with self.subTest(m=m.__name__):
                # pmovmskb eax, xmm1 (66 0f d7 c1)
                mach = run(m, bytes.fromhex('660fd7c1'),
                           regs={0: 0xDEADBEEFCAFEF00D}, xmm={1: XMM})
                self.assertEqual(mach.regs[0], MASK)
                self.assertTrue(mach.cf)
                self.assertTrue(mach.zf)
                self.assertEqual(mach.xmm[1], XMM)

    def test_qword_and_rex_forms(self):
        for m in MODULES:
            with self.subTest(m=m.__name__):
                # pmovmskb rax, xmm1 (66 48 0f d7 c1): mask only,
                # upper bits cleared, not sign-extended.
                mach = run(m, bytes.fromhex('66480fd7c1'),
                           regs={0: 0xDEADBEEFCAFEF00D}, xmm={1: XMM})
                self.assertEqual(mach.regs[0], MASK)
                # REX.R destination: pmovmskb r8d, xmm1 (66 44 0f d7 c1)
                mach = run(m, bytes.fromhex('66440fd7c1'),
                           regs={8: 0xDEADBEEFCAFEF00D}, xmm={1: XMM})
                self.assertEqual(mach.regs[8], MASK)
                # REX.B source: pmovmskb ecx, xmm8 (66 41 0f d7 c8)
                mach = run(m, bytes.fromhex('66410fd7c8'),
                           regs={1: 0xDEADBEEFCAFEF00D},
                           xmm={1: 0, 8: (1 << 128) - 1})
                self.assertEqual(mach.regs[1], 0xFFFF)
                # All-clear source gives a zero mask.
                mach = run(m, bytes.fromhex('660fd7c1'),
                           regs={0: 0xDEADBEEFCAFEF00D}, xmm={1: 0})
                self.assertEqual(mach.regs[0], 0)

    def test_invalid_forms_stay_refused(self):
        for m in MODULES:
            with self.subTest(m=m.__name__):
                # No 66 prefix is the MMX MOVMSKB, not PMOVMSKB;
                # a memory source (mod != 3) and an F3 prefix are #UD.
                for hx in ('0fd7c1', '660fd701', 'f3660fd7c1'):
                    with self.assertRaises(m.Reject):
                        m.decode(_Image(bytes.fromhex(hx)), ENTRY)

    def test_control_movzx_unchanged(self):
        for m in MODULES:
            with self.subTest(m=m.__name__):
                # movzx eax, cl (0f b6 c1)
                mach = run(m, bytes.fromhex('0fb6c1'), regs={1: 0x1234})
                self.assertEqual(mach.regs[0], 0x34)


if __name__ == '__main__':
    unittest.main()
