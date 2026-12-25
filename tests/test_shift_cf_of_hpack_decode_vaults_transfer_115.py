import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import transport_hpack_decode_115  # noqa: E402
import vaults_transfer_wrappers_115  # noqa: E402

MODULES = (transport_hpack_decode_115, vaults_transfer_wrappers_115)


def expected(op, value, width, count):
    bits = 8 * width
    mask = (1 << bits) - 1
    value &= mask
    if op == "shl":
        result = (value << count) & mask
        cf = bool(value >> (bits - count) & 1) if count <= bits else False
    elif op == "shr":
        result = value >> count
        cf = bool(value >> (count - 1) & 1) if count <= bits else False
    else:
        signed = value - (1 << bits) if value >> (bits - 1) else value
        result = (signed >> count) & mask
        cf = bool(value >> (count - 1) & 1) if count <= bits else bool(value >> (bits - 1))
    of = None
    if count == 1:
        if op == "shl":
            of = bool(result >> (bits - 1)) != cf
        elif op == "shr":
            of = bool(value >> (bits - 1))
        else:
            of = False
    return result, cf, of


class ShiftCfOfTests(unittest.TestCase):
    def run_shift(self, module, op, value, width, count, flags):
        machine = module.Machine.__new__(module.Machine)
        machine.regs = [0] * 16
        machine.regs[0] = value
        machine.cf, machine.of, machine.zf, machine.sf, machine.pf = flags
        row = module.Insn(0, 3, op, a=("r", 0), b=("i", count), width=width)
        machine.step(row)
        return machine

    def test_shifts_set_cf_and_of(self):
        for module in MODULES:
            for width in (1, 2, 4, 8):
                bits = 8 * width
                mask = (1 << bits) - 1
                values = (0, 1, mask, 1 << (bits - 1), (1 << (bits - 1)) - 1,
                          0xA5A5A5A5A5A5A5A5 & mask)
                counts = tuple(c for c in (1, 2, bits - 1, bits, bits + 1)
                               if c <= (63 if width == 8 else 31))
                for op in ("shl", "shr", "sar"):
                    for value in values:
                        for count in counts:
                            with self.subTest(module=module.__name__, op=op,
                                              width=width, value=value, count=count):
                                machine = self.run_shift(
                                    module, op, value, width, count,
                                    (True, True, True, True, True))
                                result, cf, of = expected(op, value, width, count)
                                self.assertEqual(machine.regs[0] & mask, result)
                                self.assertEqual(machine.cf, cf)
                                if of is not None:
                                    self.assertEqual(machine.of, of)
                                self.assertEqual(machine.zf, result == 0)
                                self.assertEqual(machine.sf, bool(result >> (bits - 1)))

    def test_masked_count_zero_preserves_flags(self):
        for module in MODULES:
            for width, count in ((1, 32), (2, 32), (4, 32), (8, 64)):
                for op in ("shl", "shr", "sar"):
                    with self.subTest(module=module.__name__, op=op, width=width):
                        flags = (True, False, True, False, True)
                        machine = self.run_shift(module, op, 0xA5, width, count, flags)
                        self.assertEqual(
                            (machine.cf, machine.of, machine.zf, machine.sf, machine.pf),
                            flags)
                        self.assertEqual(machine.regs[0] & ((1 << (8 * width)) - 1), 0xA5)


if __name__ == "__main__":
    unittest.main()
