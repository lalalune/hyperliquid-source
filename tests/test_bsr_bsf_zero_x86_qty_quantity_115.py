import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import quantity_pass_x86_115  # noqa: E402
import qty_map_entry_115  # noqa: E402
import x86_115  # noqa: E402

DEST = 0xAABBCCDD11223344


def run(module, data, rdx):
    machine = module.Machine(None)
    machine.regs[module.RCX] = DEST
    machine.regs[module.RDX] = rdx
    machine.step(module.decode(lambda va, n: (data + bytes(16))[:n], 0x1000))
    return machine


class BsrBsfZeroTests(unittest.TestCase):
    """BSR/BSF of zero set ZF and leave the destination
    unchanged; x86_115 halted on both, qty_map_entry and
    quantity_pass_x86 halted on BSF (their BSR already
    followed the convention)."""

    def test_x86_bsr_bsf_zero(self):
        for data in (bytes.fromhex("0fbdca"), bytes.fromhex("0fbcca")):
            m = run(x86_115, data, 0)
            self.assertTrue(m.zf)
            self.assertEqual(m.regs[x86_115.RCX], DEST)
        m = run(x86_115, bytes.fromhex("0fbcca"), 0b101000)
        self.assertFalse(m.zf)
        self.assertEqual(m.regs[x86_115.RCX], 3)

    def test_qty_quantity_bsf_zero(self):
        for module in (qty_map_entry_115, quantity_pass_x86_115):
            m = run(module, bytes.fromhex("0fbcca"), 0)
            self.assertTrue(m.zf)
            self.assertEqual(m.regs[module.RCX], DEST)
            m = run(module, bytes.fromhex("0fbcca"), 0b101000)
            self.assertFalse(m.zf)
            self.assertEqual(m.regs[module.RCX], 3)


if __name__ == "__main__":
    unittest.main()
