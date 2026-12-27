#!/usr/bin/env python3
"""Non-REX.W MOVSXD forms in transport poll shells / vault base conversion (#115).

MOVSXD (63 /r) sign-extends a 32-bit source only in its REX.W form
(MOVSXD r64, r/m32).  Without REX.W it is MOVSXD r32, r/m32: the
32-bit source is copied and bits 63:32 of the destination clear, with
no sign extension.  With 66h it is the 16-bit form: the low word is
copied and the rest of the destination is preserved.  The poll-shell
interpreter executed every 63 encoding as the REX.W form, and the
vault interpreter refused the non-REX.W forms outright.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import transport_poll_shells_115 as poll  # noqa: E402
import vault_base_conversion115 as vault  # noqa: E402

DEST = 0xAABBCCDD11223344
SRC32 = 0x80000001          # negative as i32, must not sign-extend in r32 form
SRC16 = 0x8001


def run_vault(code, rax=DEST, rcx=SRC32):
    machine = vault.Machine(None)
    machine.regs[vault.RAX] = rax
    machine.regs[vault.RCX] = rcx
    row = vault.decode(lambda va, n: code.ljust(16, b"\x90")[:n], 0x1000)
    machine.step(row)
    return machine.regs[vault.RAX]


class _Image:
    def __init__(self, code):
        self.code = code

    def read(self, va, n):
        off = va - 0x1000
        return self.code[off:off + n].ljust(n, b"\x90")


def run_poll(code, rax=DEST, rcx=SRC32):
    machine = poll.Machine(_Image(code + b"\xc3"), {}, {})
    machine.reg[0] = rax
    machine.reg[1] = rcx
    machine.reg[4] = poll.STACK_TOP
    machine.push(poll.SENTINEL)
    machine.run(0x1000)
    return machine.reg[0]


RUNNERS = (run_poll, run_vault)


class MovsxdNonwide(unittest.TestCase):
    def test_r32_form_zero_extends_without_sign_extension(self):
        # 63 c1  movsxd eax, ecx
        for run in RUNNERS:
            self.assertEqual(run(bytes.fromhex("63c1")), SRC32, run.__name__)

    def test_r16_form_preserves_upper_bits(self):
        # 66 63 c1  movsxd ax, cx
        for run in RUNNERS:
            self.assertEqual(run(bytes.fromhex("6663c1"), rcx=SRC16),
                             (DEST & ~0xFFFF) | SRC16, run.__name__)

    def test_rexw_form_still_sign_extends(self):
        # 48 63 c1  movsxd rax, ecx
        for run in RUNNERS:
            self.assertEqual(run(bytes.fromhex("4863c1")),
                             0xFFFFFFFF80000001, run.__name__)
            self.assertEqual(run(bytes.fromhex("4863c1"), rcx=0x7FFFFFFF),
                             0x7FFFFFFF, run.__name__)


if __name__ == "__main__":
    unittest.main()
