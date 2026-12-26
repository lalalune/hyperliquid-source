#!/usr/bin/env python3
"""MOVSXD (63 /r) destination width in two transport #115 emulators.

The source is always r/m32, but the destination follows operand size:
66h writes r16 (preserving bits 63:16), plain writes r32 (zeroing
bits 63:32), REX.W writes r64 (sign-extending the source).
transport_poll_shells_115 forced an 8-byte sign-extending write for
every form; transport_lz4_stream_api_115 ignored 66h and wrote r32.
"""
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import transport_lz4_stream_api_115 as lz4  # noqa: E402
import transport_poll_shells_115 as poll  # noqa: E402

ENTRY = 0x1000
RAX = 0x1122334455667788
ECX = 0x80001234


def run_lz4(raw):
    code = bytes(raw) + b"\x90" * 16

    class Img:
        patches = {}
        cache = {}

        def byte(self, va):
            return code[va - ENTRY]

        def window(self, va, n):
            return code[va - ENTRY:va - ENTRY + n]

    img = Img()
    machine = lz4.Machine(img, ENTRY, ENTRY + len(code))
    machine.regs[0] = RAX
    machine.regs[1] = ECX
    machine.step(lz4.decode(img, ENTRY))
    return machine.regs[0]


def run_poll(raw):
    code = bytes(raw) + b"\xc3" + b"\x90" * 16

    class Image:
        def read(self, va, n):
            return code[va - ENTRY:va - ENTRY + n]

    machine = poll.Machine(Image(), {}, {})
    machine.reg[0] = RAX
    machine.reg[1] = ECX
    try:
        machine.run(ENTRY)
    except Exception:
        pass  # ret-to-sentinel handling is outside this check
    return machine.reg[0]


class MovsxdWidthTests(unittest.TestCase):
    def test_r16_preserves_upper_bits(self):
        # 66 63 c1  movsxd ax, ecx
        self.assertEqual(run_lz4([0x66, 0x63, 0xC1]), 0x1122334455661234)
        self.assertEqual(run_poll([0x66, 0x63, 0xC1]), 0x1122334455661234)

    def test_r32_zero_extends(self):
        # 63 c1  movsxd eax, ecx
        self.assertEqual(run_lz4([0x63, 0xC1]), 0x0000000080001234)
        self.assertEqual(run_poll([0x63, 0xC1]), 0x0000000080001234)

    def test_r64_sign_extends_and_rex_w_overrides_66(self):
        # 48 63 c1 / 66 48 63 c1  movsxd rax, ecx
        self.assertEqual(run_lz4([0x48, 0x63, 0xC1]), 0xFFFFFFFF80001234)
        self.assertEqual(run_poll([0x48, 0x63, 0xC1]), 0xFFFFFFFF80001234)
        self.assertEqual(run_lz4([0x66, 0x48, 0x63, 0xC1]), 0xFFFFFFFF80001234)
        self.assertEqual(run_poll([0x66, 0x48, 0x63, 0xC1]), 0xFFFFFFFF80001234)


if __name__ == "__main__":
    unittest.main()
