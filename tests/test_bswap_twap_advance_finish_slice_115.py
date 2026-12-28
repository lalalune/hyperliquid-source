import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import twap_advance_115 as advance  # noqa: E402
import twap_finish_115 as finish_mod  # noqa: E402
import twap_slice_115 as slice_mod  # noqa: E402

TARGETS = (advance, finish_mod, slice_mod)


def step_bytes(target, code, regs=None):
    buf = bytes(code) + b"\x90" * 16
    row = target.decode(lambda va, n: buf[va - 0x1000 : va - 0x1000 + n], 0x1000)
    machine = target.Machine.__new__(target.Machine)
    machine.regs = [0] * 16
    for reg, value in (regs or {}).items():
        machine.regs[reg] = value
    machine.cf = machine.zf = machine.sf = machine.of = machine.pf = True
    machine.step(row)
    return row, machine


class BswapTests(unittest.TestCase):
    def test_bswap_r64_reverses_all_eight_bytes(self):
        for target in TARGETS:
            # 48 0f c8 = bswap rax
            row, machine = step_bytes(
                target, b"\x48\x0f\xc8", {0: 0x0123456789ABCDEF}
            )
            self.assertEqual((row.op, row.width, row.a), ("bswap", 8, ("r", 0)))
            self.assertEqual(machine.regs[0], 0xEFCDAB8967452301)
            # BSWAP does not affect flags.
            self.assertTrue(
                machine.cf and machine.zf and machine.sf and machine.of and machine.pf
            )

    def test_bswap_r32_zero_extends(self):
        for target in TARGETS:
            # 0f cb = bswap ebx: only the low dword is reversed and the
            # upper half of rbx is cleared.
            row, machine = step_bytes(
                target, b"\x0f\xcb", {3: 0xFFFFFFFF89ABCDEF}
            )
            self.assertEqual((row.op, row.width, row.a), ("bswap", 4, ("r", 3)))
            self.assertEqual(machine.regs[3], 0xEFCDAB89)

    def test_bswap_rex_b_extends_register(self):
        for target in TARGETS:
            # 49 0f c8 = bswap r8; 41 0f c9 = bswap r9d
            row, machine = step_bytes(
                target, b"\x49\x0f\xc8", {8: 0x0123456789ABCDEF}
            )
            self.assertEqual((row.op, row.width, row.a), ("bswap", 8, ("r", 8)))
            self.assertEqual(machine.regs[8], 0xEFCDAB8967452301)
            row, machine = step_bytes(
                target, b"\x41\x0f\xc9", {9: 0xFFFFFFFF89ABCDEF}
            )
            self.assertEqual((row.op, row.width, row.a), ("bswap", 4, ("r", 9)))
            self.assertEqual(machine.regs[9], 0xEFCDAB89)

    def test_bswap_r16_refused(self):
        # 66 0f c8 = bswap ax: the 16-bit result is undefined (Intel SDM),
        # so the interpreter must refuse it rather than invent a value.
        for target in TARGETS:
            buf = b"\x66\x0f\xc8" + b"\x90" * 16
            with self.assertRaises(target.EvidenceError):
                target.decode(
                    lambda va, n: buf[va - 0x1000 : va - 0x1000 + n], 0x1000
                )


if __name__ == "__main__":
    unittest.main()
