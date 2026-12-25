import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import action_wire_nonce_admission_115  # noqa: E402
import action_wire_signing_digest_115  # noqa: E402

MODULES = (action_wire_nonce_admission_115, action_wire_signing_digest_115)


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
                counts = tuple(c for c in (1, 2, bits - 1, bits, bits + 1) if c <= (63 if width == 8 else 31))
                for op in ("shl", "shr", "sar"):
                    for value in values:
                        for count in counts:
                            with self.subTest(module=module.__name__, op=op,
                                              width=width, value=value, count=count):
                                # None sentinels: a stale CF/OF cannot pass.
                                m = self.run_shift(module, op, value, width, count,
                                                   (None, None, None, None, None))
                                result, cf, of = expected(op, value, width, count)
                                self.assertEqual(m.regs[0] & mask, result)
                                self.assertEqual(m.cf, cf)
                                if of is not None:
                                    self.assertEqual(m.of, of)
                                self.assertEqual(m.zf, result == 0)
                                self.assertEqual(m.sf, bool(result >> (bits - 1)))
                                self.assertEqual(m.condition(2), cf)   # jb
                                self.assertEqual(m.condition(3), not cf)  # jae

    def test_count_zero_preserves_flags(self):
        for module in MODULES:
            for op in ("shl", "shr", "sar"):
                with self.subTest(module=module.__name__, op=op):
                    flags = (True, True, True, True, False)
                    m = self.run_shift(module, op, 0x80, 1, 0, flags)
                    self.assertEqual(m.regs[0] & 0xFF, 0x80)
                    self.assertEqual((m.cf, m.of, m.zf, m.sf, m.pf), flags)


if __name__ == "__main__":
    unittest.main()
