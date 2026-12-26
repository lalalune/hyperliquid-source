#!/usr/bin/env python3
"""Byte SHL (C0 /4) shift-count masking in the hash-quorum / hip3-limits
#115 emulators.

In 64-bit mode the processor masks the shift count to 6 bits, so an
immediate count of 32..63 shifts a byte operand out entirely (result
0, ZF=1, CF=0).  Both tools masked to 5 bits instead, aliasing those
counts to 0..31: `shl al, 32` was a no-op that left the flags alone
and `shl al, 33` shifted by 1.
"""
import importlib.util
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
ENTRY = 0x1000
UPPER = 0x1122334455667700


def _load(name):
    spec = importlib.util.spec_from_file_location(
        name, ROOT / 'tools' / (name + '.py'))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


MODULES = (_load('hash_quorum_state_wire_115'),
           _load('hip3_limits_schema_codec_115'))


class _Image:
    """Minimal image: decode() only needs read() and a cache."""

    def __init__(self, code):
        self.code = code
        self.cache = {}

    def read(self, va, n):
        off = va - ENTRY
        return (self.code[off:off + n] + b'\x90' * n)[:n]


def shl_al(module, value, count, zf=False, cf=True):
    # c0 e0 ib = shl al, imm8; c3 = ret
    image = _Image(bytes([0xC0, 0xE0, count, 0xC3]))
    mach = module.Machine(image, {})
    mach.regs[0] = UPPER | value
    mach.zf = zf
    mach.cf = cf
    mach.run(ENTRY)
    return mach.regs[0], mach.zf, mach.cf


class ShlByteCountMask63Test(unittest.TestCase):
    def test_counts_32_to_63_shift_byte_out(self):
        for m in MODULES:
            for count in (32, 33, 63):
                with self.subTest(m=m.__name__, count=count):
                    self.assertEqual(shl_al(m, 0xFF, count),
                                     (UPPER, True, False))

    def test_count_64_masks_to_zero_flags_unchanged(self):
        for m in MODULES:
            with self.subTest(m=m.__name__):
                self.assertEqual(shl_al(m, 0x81, 64, zf=False, cf=True),
                                 (UPPER | 0x81, False, True))
                # 65 masks to 1, like an immediate count of 1.
                self.assertEqual(shl_al(m, 0x81, 65),
                                 (UPPER | 0x02, False, True))

    def test_small_counts_unchanged(self):
        for m in MODULES:
            with self.subTest(m=m.__name__):
                self.assertEqual(shl_al(m, 0x81, 1),
                                 (UPPER | 0x02, False, True))
                # Count 8: CF is the last bit out (bit 0 here).
                self.assertEqual(shl_al(m, 0xFF, 8), (UPPER, True, True))
                self.assertEqual(shl_al(m, 0xFE, 8), (UPPER, True, False))
                # Count 9 already shifted past the byte: CF=0.
                self.assertEqual(shl_al(m, 0xFF, 9), (UPPER, True, False))


if __name__ == '__main__':
    unittest.main()
