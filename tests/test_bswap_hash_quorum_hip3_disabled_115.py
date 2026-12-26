#!/usr/bin/env python3
"""BSWAP (0F C8+rd) in two #115 tools.

Both interpreters byte-swap through other forms (their hip3 siblings
already decode BSWAP) but rejected 0F C8+rd itself with "unsupported
opcode".  The 32-bit form byte-reverses EAX..EDI and zero-extends,
the REX.W form byte-reverses the full 64-bit register, REX.B selects
r8d..r15d/r8..r15, flags are untouched, and the 66h r16 form (result
undefined per Intel SDM) stays refused unless REX.W overrides it.
"""
import importlib.util
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))


def load(name):
    spec = importlib.util.spec_from_file_location(
        name, ROOT / "tools" / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


MODULES = [load("hash_quorum_state_wire_115"),
           load("hip3_disabled_state_codec_115")]
VA = 0x1000


class Image:
    def __init__(self, code):
        self.code = code.ljust(16, b"\x90")
        self.cache = {}
        self.reloc = {}

    def read(self, va, n):
        return self.code[va - VA:va - VA + n]


def run(module, code, regs=None, zf=True, cf=True):
    machine = module.Machine(Image(code + b"\xc3"), {})
    for r, v in (regs or {}).items():
        machine.regs[r] = v
    machine.zf, machine.cf = zf, cf
    machine.run(VA)
    return machine


class Bswap(unittest.TestCase):
    def test_r32_zero_extends_and_r64_reverses(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                # 0f c8 = bswap eax: 0x1122334455667788 -> 0x88776655
                m = run(module, bytes.fromhex("0fc8"),
                        {0: 0x1122334455667788})
                self.assertEqual(m.regs[0], 0x88776655)
                self.assertEqual((m.zf, m.cf), (True, True))
                # 48 0f c9 = bswap rcx, full 64-bit reversal.
                m = run(module, bytes.fromhex("480fc9"),
                        {1: 0x0123456789ABCDEF}, zf=False, cf=False)
                self.assertEqual(m.regs[1], 0xEFCDAB8967452301)
                self.assertEqual((m.zf, m.cf), (False, False))

    def test_rex_b_and_rex_w_overrides_66(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                # 41 0f ca = bswap r10d
                m = run(module, bytes.fromhex("410fca"),
                        {10: 0xAABBCCDD11223344})
                self.assertEqual(m.regs[10], 0x44332211)
                # 66 48 0f c8 = data16 bswap rax (REX.W wins)
                m = run(module, bytes.fromhex("66480fc8"),
                        {0: 0x0123456789ABCDEF})
                self.assertEqual(m.regs[0], 0xEFCDAB8967452301)

    def test_opsize16_and_rep_prefixes_refused(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                # 66 0f c8 = bswap ax: result undefined, refused.
                with self.assertRaises(module.Reject):
                    run(module, bytes.fromhex("660fc8"), {0: 0x1234})
                for prefix in (0xF2, 0xF3):
                    with self.assertRaises(module.Reject):
                        run(module, bytes([prefix, 0x0F, 0xC8]),
                            {0: 0x11223344})


if __name__ == "__main__":
    unittest.main()
