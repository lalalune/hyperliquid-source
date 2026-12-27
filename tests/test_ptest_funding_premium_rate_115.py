import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import funding_premium115  # noqa: E402
import funding_rate115  # noqa: E402

MODULES = (funding_premium115, funding_rate115)


def decode(module, hex_bytes):
    data = bytes.fromhex(hex_bytes) + b"\x00" * 8
    return module.decode(lambda va, count: data[:count], 0)


def run(module, left, right):
    machine = module.Machine.__new__(module.Machine)
    machine.regs = [0] * 16
    machine.xmm = [0] * 16
    machine.xmm[1] = left
    machine.xmm[2] = right
    machine.cf = machine.of = machine.zf = True
    machine.sf = machine.pf = True
    machine.step(decode(module, "660f3817ca"))  # ptest xmm1, xmm2
    return machine


class PtestTests(unittest.TestCase):
    def test_decode_register_memory_and_extended(self):
        for module in MODULES:
            row = decode(module, "660f3817ca")
            self.assertEqual((row.op, row.size, row.width, row.a, row.b),
                             ("ptest", 5, 16, ("x", 1), ("x", 2)))
            row = decode(module, "660f381718")  # ptest xmm3, [rax]
            self.assertEqual((row.op, row.size, row.a), ("ptest", 5, ("x", 3)))
            self.assertEqual(row.b[0], "m")
            row = decode(module, "66450f3817ca")  # REX.R + REX.B
            self.assertEqual((row.size, row.a, row.b), (6, ("x", 9), ("x", 10)))
            # The 66 prefix is mandatory; F2/F3 forms are not PTEST.
            for bad in ("0f3817ca", "f20f3817ca", "f3660f3817ca"):
                with self.assertRaises(module.EvidenceError):
                    decode(module, bad)

    def test_execute_flags(self):
        for module in MODULES:
            # Overlapping and right not a subset of left: ZF=0, CF=0.
            machine = run(module, 0xF0, 0xFF)
            self.assertFalse(machine.zf or machine.cf)
            self.assertFalse(machine.of or machine.sf or machine.pf)
            self.assertEqual(machine.xmm[1], 0xF0)
            # Disjoint: ZF=1, CF=0.
            machine = run(module, 0x0F, 0xF0)
            self.assertTrue(machine.zf)
            self.assertFalse(machine.cf)
            # Right subset of left (incl. high lane): ZF=0, CF=1.
            machine = run(module, (1 << 127) | 0xFF, 1 << 127)
            self.assertFalse(machine.zf)
            self.assertTrue(machine.cf)
            # Zero right operand: ZF=1, CF=1.
            machine = run(module, 0xFF, 0)
            self.assertTrue(machine.zf and machine.cf)


if __name__ == "__main__":
    unittest.main()
