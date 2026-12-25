import pathlib
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import re015_btreeset_u32_115  # noqa: E402
import risk_outcome_set_115  # noqa: E402


class FakeImage:
    def __init__(self, code):
        self._code = code

    def code(self, va, size):
        return (self._code + b"\x90" * size)[:size]


class ImulFlagTests(unittest.TestCase):
    def run_imul(self, module, code, rax):
        machine = module.Machine(FakeImage(code))
        machine.regs[0] = rax
        machine.cf = machine.of = None
        machine.step(0x1000)
        return machine

    def test_imul_imm_sets_cf_and_of_on_overflow(self):
        for module in (re015_btreeset_u32_115, risk_outcome_set_115):
            cases = [
                # imul eax, eax, 4 with eax = 2**30: product 2**32 overflows.
                (b"\x69\xc0" + struct.pack("<i", 4), 0x40000000, 0, True),
                # imul eax, eax, 4 with eax = 3: product fits.
                (b"\x69\xc0" + struct.pack("<i", 4), 3, 12, False),
                # imul eax, eax, -3 with eax = -2: product 6 fits.
                (b"\x6b\xc0\xfd", 0xFFFFFFFE, 6, False),
                # imul eax, eax, -1 with eax = INT32_MIN: product overflows.
                (b"\x6b\xc0\xff", 0x80000000, 0x80000000, True),
                # imul rax, rax, 4 with rax = 2**62: product overflows.
                (b"\x48\x6b\xc0\x04", 1 << 62, 0, True),
                # imul rax, rax, 2 with rax = -3: product -6 fits.
                (b"\x48\x6b\xc0\x02", (1 << 64) - 3, (1 << 64) - 6, False),
            ]
            for code, rax, result, overflow in cases:
                with self.subTest(module=module.__name__, code=code.hex(), rax=rax):
                    machine = self.run_imul(module, code, rax)
                    self.assertEqual(machine.regs[0], result)
                    self.assertEqual(machine.cf, overflow)
                    self.assertEqual(machine.of, overflow)


if __name__ == "__main__":
    unittest.main()
