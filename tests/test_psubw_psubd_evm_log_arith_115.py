#!/usr/bin/env python3
"""PSUBW/PSUBD 66 0F F9/FA in the evm-log and evm-arith interpreters (#115).

Both decoders modelled the neighbouring packed subtract PSUBQ
(66 0F FB) but had no decode arm for the word/dword lane forms, so
every PSUBW/PSUBD raised "unsupported opcode" (evm-log in its own
decode/step, evm-arith in its decode wrapper / XMachine.step). The fix decodes and
executes both: wrapping subtract per 16/32-bit lane (no borrow
between lanes), an aligned m128 source, REX.R destination extension,
flags untouched; the MMX form without 66h and F2/F3-prefixed forms
stay refused.
"""
import pathlib
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import evm_arith_opcodes_115 as arith  # noqa: E402
import evm_log_opcodes_115 as log  # noqa: E402

VA = 0x1000
SRC_AT = 0x20000  # 16-byte aligned


class FakeImage:
    """Minimal image: code bytes at VA, no ELF sections."""

    def __init__(self, code):
        self.data = code.ljust(32, b"\x90")
        self.relative = {}

    def code(self, va, size):
        return self.data[va - VA:va - VA + size]

    def section_of(self, va):
        return (None, None)

    def read(self, va, size):
        raise AssertionError(f"unexpected image read at {va:#x}")


def make(module, hexbytes):
    cls = module.Machine if module is log else module.XMachine
    return cls(FakeImage(bytes.fromhex(hexbytes)))


MODULES = (log, arith)


def lanes(values, width):
    fmt = "<%d%s" % (len(values), "H" if width == 16 else "I")
    return int.from_bytes(struct.pack(fmt, *values), "little")


class PsubwPsubd(unittest.TestCase):
    def test_psubw_register_wrapping_lanes(self):
        dest = [0x0000, 0x0001, 0x8000, 0xFFFF, 0x1234, 0x0000, 0x7FFF, 0x0100]
        src = [0x0001, 0x0001, 0x8001, 0x0001, 0x1235, 0xFFFF, 0x8000, 0x00FF]
        want = [(a - b) & 0xFFFF for a, b in zip(dest, src)]
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = make(module, "660ff9c1")  # psubw xmm0, xmm1
                m.xmm[0] = lanes(dest, 16)
                m.xmm[1] = lanes(src, 16)
                m.zf = m.cf = True
                self.assertEqual(m.step(VA), VA + 4)
                self.assertEqual(m.xmm[0], lanes(want, 16))
                self.assertEqual(m.xmm[1], lanes(src, 16))
                self.assertTrue(m.zf and m.cf and not m.sf and not m.pf)

    def test_psubd_register_wrapping_lanes(self):
        dest = [0x00000000, 0x80000000, 0xFFFFFFFF, 0x00010000]
        src = [0x00000001, 0x80000001, 0x00000001, 0x0000FFFF]
        want = [(a - b) & 0xFFFFFFFF for a, b in zip(dest, src)]
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = make(module, "660ffac1")  # psubd xmm0, xmm1
                m.xmm[0] = lanes(dest, 32)
                m.xmm[1] = lanes(src, 32)
                self.assertEqual(m.step(VA), VA + 4)
                self.assertEqual(m.xmm[0], lanes(want, 32))

    def test_psubw_memory_source_and_alignment(self):
        dest = [0x0010] * 8
        src = [0x0020] * 8
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = make(module, "660ff900")  # psubw xmm0, [rax]
                m.add_region(SRC_AT, 0x100)
                m.store(SRC_AT, 16, lanes(src, 16))
                m.regs[0] = SRC_AT
                m.xmm[0] = lanes(dest, 16)
                self.assertEqual(m.step(VA), VA + 4)
                self.assertEqual(m.xmm[0], lanes([0xFFF0] * 8, 16))
                # Legacy SSE m128 must be 16-byte aligned.
                m = make(module, "660ff900")
                m.add_region(SRC_AT, 0x100)
                m.store(SRC_AT, 16, lanes(src, 16))
                m.regs[0] = SRC_AT + 1
                m.xmm[0] = lanes(dest, 16)
                with self.assertRaises(module.ToolError):
                    m.step(VA)
                self.assertEqual(m.xmm[0], lanes(dest, 16))

    def test_rex_r_destination(self):
        for module in MODULES:
            with self.subTest(module=module.__name__):
                m = make(module, "66440ff9c1")  # psubw xmm8, xmm1
                m.xmm[8] = lanes([5] * 8, 16)
                m.xmm[1] = lanes([7] * 8, 16)
                self.assertEqual(m.step(VA), VA + 5)
                self.assertEqual(m.xmm[8], lanes([0xFFFE] * 8, 16))
                self.assertEqual(m.xmm[0], 0)

    def test_mmx_and_f2_f3_forms_refused(self):
        for module in MODULES:
            for hexbytes in ("0ff9c1", "0ffac1", "f3660ff9c1", "f2660ffac1"):
                with self.subTest(module=module.__name__, code=hexbytes):
                    m = make(module, hexbytes)
                    m.xmm[0] = lanes([5] * 8, 16)
                    m.xmm[1] = lanes([7] * 8, 16)
                    with self.assertRaises(module.ToolError):
                        m.step(VA)
                    self.assertEqual(m.xmm[0], lanes([5] * 8, 16))

    def test_decode_shape(self):
        for module in MODULES:
            for hexbytes, op in (("660ff9c1", 0x0FF9), ("660ffac1", 0x0FFA)):
                form = module.decode(bytes.fromhex(hexbytes).ljust(16, b"\x90"), VA)
                self.assertEqual(form["op"], op)
                self.assertEqual(form["len"], 4)
                self.assertEqual(form["reg"], 0)
                self.assertEqual(form["rm"], ("r", 1))


if __name__ == "__main__":
    unittest.main()
