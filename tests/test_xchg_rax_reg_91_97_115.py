#!/usr/bin/env python3
"""XCHG rAX, r (91-97) in the node #115 interpreters.

Both decoders handled only 90 (NOP, or XCHG rAX, r8 with REX.B) and
raised "undecodable opcode" on 91-97, the ordinary XCHG rAX, r form.
Per Intel SDM, 91-97 exchange rAX with the named register at the
operand size selected by 66h/REX.W, REX.B extends the register to
r8-r15, a 16-bit exchange preserves bits 63:16 of both registers, a
32-bit exchange zero-extends both, and no flag moves.  90 without
REX.B stays the one-byte NOP.
"""
import pathlib
import sys
import types
import unittest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "tools"))
sys.modules.setdefault("elf_index", types.SimpleNamespace(sections=lambda d: []))
sys.modules.setdefault(
    "fde_extents", types.SimpleNamespace(eh_frame_records=lambda d: []))
import action_timed_router_115 as timed  # noqa: E402
import book_peer_clear_115 as book  # noqa: E402

MODULES = (timed, book)
A = 0xAAAAAAAAAAAAAAAA
B = 0xBBBBBBBBBBBBBBBB


def run(mod, code, regs):
    row = mod.decode(lambda va, n: code + b"\x00" * 16, 0x1000)
    machine = mod.Machine.__new__(mod.Machine)
    machine.regs = [0] * 16
    for reg, value in regs.items():
        machine.regs[reg] = value
    machine.cf = machine.zf = machine.sf = machine.of = machine.pf = True
    nxt = machine.step(row)
    flags = (machine.cf, machine.zf, machine.sf, machine.of, machine.pf)
    return machine.regs, nxt - 0x1000, flags


class XchgRaxReg(unittest.TestCase):
    def test_32bit_zero_extends_both(self):
        # 91: xchg eax, ecx
        for mod in MODULES:
            regs, size, flags = run(mod, bytes([0x91]), {0: A, 1: B})
            self.assertEqual((regs[0], regs[1], size),
                             (0xBBBBBBBB, 0xAAAAAAAA, 1), mod.__name__)
            self.assertEqual(flags, (True,) * 5, mod.__name__)

    def test_rex_w_b_64bit_r9(self):
        # 49 91: xchg rax, r9
        for mod in MODULES:
            regs, size, _ = run(mod, bytes([0x49, 0x91]), {0: A, 9: B})
            self.assertEqual((regs[0], regs[9], size), (B, A, 2),
                             mod.__name__)

    def test_66_16bit_preserves_upper(self):
        # 66 93: xchg ax, bx
        for mod in MODULES:
            regs, size, _ = run(mod, bytes([0x66, 0x93]), {0: A, 3: B})
            self.assertEqual(
                (regs[0], regs[3], size),
                (0xAAAAAAAAAAAABBBB, 0xBBBBBBBBBBBBAAAA, 2), mod.__name__)

    def test_90_nop_control(self):
        # 90: nop (rax unchanged); 49 90: xchg rax, r8
        for mod in MODULES:
            regs, size, _ = run(mod, bytes([0x90]), {0: A, 8: B})
            self.assertEqual((regs[0], regs[8], size), (A, B, 1),
                             mod.__name__)
            regs, size, _ = run(mod, bytes([0x49, 0x90]), {0: A, 8: B})
            self.assertEqual((regs[0], regs[8], size), (B, A, 2),
                             mod.__name__)


if __name__ == "__main__":
    unittest.main()
