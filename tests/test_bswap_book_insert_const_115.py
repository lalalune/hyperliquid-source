import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import book_insert_ring_115  # noqa: E402
import const_name_flow_115  # noqa: E402

MODULES = (book_insert_ring_115, const_name_flow_115)
RAX, R8, R15 = 0, 8, 15


def decode(module, hex_bytes):
    data = bytes.fromhex(hex_bytes) + b"\x00" * 8
    return module.decode(lambda va, count: data[:count], 0)


def run(module, hex_bytes, regs):
    machine = module.Machine.__new__(module.Machine)
    machine.regs = [0] * 16
    for reg, value in regs.items():
        machine.regs[reg] = value
    machine.xmm = [0] * 16
    machine.cf = machine.of = machine.zf = True
    machine.sf = machine.pf = machine.af = True
    machine.step(decode(module, hex_bytes))
    return machine


class BswapTests(unittest.TestCase):
    def test_decode_widths_and_extended_registers(self):
        for module in MODULES:
            row = decode(module, "0fc8")
            self.assertEqual((row.op, row.size, row.width, row.a),
                             ("bswap", 2, 4, ("r", RAX)))
            row = decode(module, "410fc8")
            self.assertEqual((row.size, row.width, row.a),
                             (3, 4, ("r", R8)))
            row = decode(module, "480fc8")
            self.assertEqual((row.size, row.width, row.a),
                             (3, 8, ("r", RAX)))
            row = decode(module, "490fcf")
            self.assertEqual((row.size, row.width, row.a),
                             (3, 8, ("r", R15)))
            # The 16-bit form is undefined.
            with self.assertRaises(module.EvidenceError):
                decode(module, "660fc8")
            # Sibling still decodes.
            self.assertEqual(decode(module, "0fbdc3").op, "bsr")

    def test_execute_32_bit_zero_extends_and_preserves_flags(self):
        for module in MODULES:
            machine = run(module, "0fc8", {RAX: 0xDEADBEEF11223344})
            self.assertEqual(machine.regs[RAX], 0x44332211)
            self.assertTrue(machine.cf and machine.of and machine.zf
                            and machine.sf and machine.pf and machine.af)

    def test_execute_64_bit_and_extended_register(self):
        for module in MODULES:
            machine = run(module, "480fc8", {RAX: 0x0102030405060708})
            self.assertEqual(machine.regs[RAX], 0x0807060504030201)
            machine = run(module, "490fcf", {R15: 0xA1B2C3D4E5F60718})
            self.assertEqual(machine.regs[R15], 0x1807F6E5D4C3B2A1)
            self.assertTrue(machine.cf and machine.of and machine.zf)


if __name__ == "__main__":
    unittest.main()
