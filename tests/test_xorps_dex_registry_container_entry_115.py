"""XORPS xmm, xmm/m128 (0F 57) in the dex-registry container/entry tools.

Both tools run concrete node #115 bodies through their own x86 decoder and
model the packed-single siblings MOVUPS/MOVAPS (0F 10/11/28/29), but their
XORPS branch only accepted the self-register zeroing form: `xorps xmm1, xmm2`
and `xorps xmm1, m128` raised Reject('unsupported xorps form').  XORPS is the
plain 128-bit bitwise xor (EFLAGS untouched, m128 must be 16-byte aligned);
66 0F 57 is XORPD and F3 0F 57 is invalid, so those prefixes stay refused.
"""
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import dex_registry_container_writers_115 as container  # noqa: E402
import dex_registry_entry_stages_115 as entry  # noqa: E402

CODE = 0x1000_0000
DATA = 0x1000_1000
A = 0x0123456789abcdef_fedcba9876543210
B = 0x0f0f0f0f0f0f0f0f_f0f0f0f0f0f0f0f0


class Image:
    def __init__(self, code):
        self.cache = {}
        self.reloc = {}
        self.code = code

    def read(self, va, n):
        off = va - CODE
        return (self.code[off:off + n] + bytes(n))[:n]


def run(mod, code, xmm=None, regs=None, data=None):
    m = mod.Machine(Image(code + b'\xc3'), set(), {}, {}, set())
    for i, v in (xmm or {}).items():
        m.xmm[i] = v
    for i, v in (regs or {}).items():
        m.regs[i] = v
    if data is not None:
        m.poke(DATA, data)
    m.zf = m.cf = True
    m.run(CODE)
    return m


class XorpsTest(unittest.TestCase):
    def check(self, fn):
        for mod in (container, entry):
            with self.subTest(tool=mod.__name__):
                fn(mod)

    def test_register(self):
        # xorps xmm1, xmm2
        self.check(lambda mod: self.assertEqual(
            run(mod, bytes.fromhex('0f57ca'), {1: A, 2: B}).xmm[1], A ^ B))

    def test_self_zeroes_and_flags_kept(self):
        def fn(mod):
            m = run(mod, bytes.fromhex('0f57c9'), {1: A})
            self.assertEqual(m.xmm[1], 0)
            self.assertTrue(m.zf and m.cf)
        self.check(fn)

    def test_memory_and_rip_relative(self):
        # xorps xmm1, [rax] ; xorps xmm1, [rip+0x19]
        self.check(lambda mod: self.assertEqual(
            run(mod, bytes.fromhex('0f5708'), {1: A}, {0: DATA},
                B.to_bytes(16, 'little')).xmm[1], A ^ B))
        code = bytes.fromhex('0f570d19000000')
        def fn(mod):
            m = mod.Machine(Image(code + b'\xc3'), set(), {}, {}, set())
            m.xmm[1] = A
            m.poke(CODE + len(code) + 0x19, B.to_bytes(16, 'little'))
            m.run(CODE)
            self.assertEqual(m.xmm[1], A ^ B)
        self.check(fn)

    def test_rex_registers(self):
        # xorps xmm9, xmm10 (REX.R + REX.B)
        self.check(lambda mod: self.assertEqual(
            run(mod, bytes.fromhex('450f57ca'), {9: A, 10: B}).xmm[9], A ^ B))

    def test_unaligned_memory_computes(self):
        # XORPS xmm, m128 has no alignment requirement (that fault is
        # MOVAPS'): an unaligned source computes A ^ B.
        def fn(mod):
            m = run(mod, bytes.fromhex('0f5708'), {1: A}, {0: DATA + 1},
                    b'\x00' + B.to_bytes(16, 'little'))
            self.assertEqual(m.xmm[1], A ^ B)
        self.check(fn)

    def test_prefixes_refused(self):
        # 66 0F 57 (xorpd) and F3 0F 57 (invalid) must not decode as xorps.
        def fn(mod):
            for code in ('660f57ca', 'f30f57ca', 'f20f57ca'):
                with self.assertRaises(mod.Reject):
                    run(mod, bytes.fromhex(code), {1: A, 2: B})
        self.check(fn)


if __name__ == '__main__':
    unittest.main()
