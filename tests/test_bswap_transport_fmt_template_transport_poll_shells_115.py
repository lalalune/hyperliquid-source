#!/usr/bin/env python3
"""BSWAP (0F C8+rd) in the transport fmt-template/poll-shells #115 emulators.

The fmt-template interpreter (node #115 format-template 0x1680500, driven
by the peer/client-block error Display body 0x564ad60) and the poll-shells
interpreter (tcp_stream write-all shell 0x5ab3a50, tcp write compression
gate 0x5ab6ce0) both refused every BSWAP form, although BSWAP r32/r64 is
a plain register-only instruction: byte-reverse the operand, zero-extend
the 32-bit result, leave flags untouched.  The 66h r16 form has an
undefined result (Intel SDM) and must stay refused; REX.W overrides 66h
to the 64-bit form.
"""
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import transport_fmt_template_115 as fmt  # noqa: E402
import transport_poll_shells_115 as poll  # noqa: E402

PAD = bytes([0x90] * 16)
ENTRY = 0x1000


def dec_fmt(raw):
    va, mn, ops, nxt = fmt.Decoder(bytes(raw) + PAD, ENTRY).decode(0)
    return mn, ops, nxt - va


def dec_poll(raw):
    return poll.decode(bytes(raw) + PAD, ENTRY)


def run_fmt(raw, reg, value):
    va, mn, ops, nxt = fmt.Decoder(bytes(raw) + PAD, ENTRY).decode(0)
    machine = fmt.Machine([(va, mn, ops, nxt)], None, {})
    machine.setreg(reg, value)
    machine.cf, machine.zf = True, False
    machine.run(ENTRY, stop=(nxt,))
    return machine


def run_poll(raw, reg, value):
    code = bytes(raw) + b"\xc3" + PAD

    class Image:
        def read(self, va, n):
            return code[va - ENTRY:va - ENTRY + n]

    machine = poll.Machine(Image(), {}, {})
    machine.reg[reg] = value
    machine.flags = poll.CF | poll.ZF
    try:
        machine.run(ENTRY)
    except Exception:
        pass  # ret-to-sentinel handling is outside this check
    return machine


class BswapTests(unittest.TestCase):
    def test_decode_r32_r64_rex_b(self):
        self.assertEqual(dec_fmt([0x0F, 0xC9]), ("bswap", [("r", 1, 4)], 2))
        self.assertEqual(dec_fmt([0x48, 0x0F, 0xC9]), ("bswap", [("r", 1, 8)], 3))
        self.assertEqual(dec_fmt([0x49, 0x0F, 0xC8]), ("bswap", [("r", 8, 8)], 3))
        ins = dec_poll([0x0F, 0xC9])
        self.assertEqual((ins.op, ins.size, ins.a, ins.length), ("bswap", 4, ("r", 1), 2))
        ins = dec_poll([0x49, 0x0F, 0xC8])
        self.assertEqual((ins.op, ins.size, ins.a, ins.length), ("bswap", 8, ("r", 8), 3))

    def test_execute_r32_zero_extends_flags_untouched(self):
        machine = run_fmt([0x0F, 0xC9], 1, 0xDEADBEEF12345678)
        self.assertEqual(machine.regs[1], 0x78563412)
        self.assertEqual((machine.cf, machine.zf), (True, False))
        machine = run_poll([0x0F, 0xC9], 1, 0xDEADBEEF12345678)
        self.assertEqual(machine.reg[1], 0x78563412)
        self.assertEqual(machine.flags, poll.CF | poll.ZF)

    def test_execute_r64_and_rex_w_overrides_66(self):
        machine = run_fmt([0x66, 0x48, 0x0F, 0xC9], 1, 0x0123456789ABCDEF)
        self.assertEqual(machine.regs[1], 0xEFCDAB8967452301)
        machine = run_poll([0x66, 0x48, 0x0F, 0xC9], 1, 0x0123456789ABCDEF)
        self.assertEqual(machine.reg[1], 0xEFCDAB8967452301)
        machine = run_poll([0x49, 0x0F, 0xC8], 8, 0x0123456789ABCDEF)
        self.assertEqual(machine.reg[8], 0xEFCDAB8967452301)

    def test_r16_and_prefixed_forms_refused(self):
        with self.assertRaises(Exception):
            dec_fmt([0x66, 0x0F, 0xC9])
        with self.assertRaises(Exception):
            dec_poll([0x66, 0x0F, 0xC9])
        with self.assertRaises(Exception):
            dec_poll([0xF3, 0x0F, 0xC9])
        with self.assertRaises(Exception):
            dec_poll([0xF0, 0x0F, 0xC9])


if __name__ == "__main__":
    unittest.main()
