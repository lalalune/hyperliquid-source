import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import mid_market_order_builder_115  # noqa: E402
import order_band_gates_115  # noqa: E402

MODULES = (mid_market_order_builder_115, order_band_gates_115)
LEFT = bytes(range(0, 256, 17))          # 00 11 22 ... ff
RIGHT = bytes(range(255, -1, -17))       # ff ee dd ... 00


def decode(module, hex_bytes):
    data = bytes.fromhex(hex_bytes) + b"\x00" * 8
    return module.decode(lambda va, count: data[:count], 0)


def run(module, hex_bytes, left, right):
    row = decode(module, hex_bytes)
    machine = module.Machine.__new__(module.Machine)
    machine.regs = [0] * 16
    machine.xmm = [0] * 16
    machine.xmm[1] = int.from_bytes(left, "little")
    machine.xmm[2] = int.from_bytes(right, "little")
    machine.memory = None
    machine.cf = machine.zf = machine.sf = True
    machine.of = machine.pf = False
    machine.step(row)
    return machine


class PavgTests(unittest.TestCase):
    def test_decode_and_reject_mmx_form(self):
        for module in MODULES:
            for hex_bytes, op, dest in (("660fe0ca", "pavgb", ("x", 1)),
                                        ("660fe3ca", "pavgw", ("x", 1)),
                                        ("66440fe0ca", "pavgb", ("x", 9))):
                row = decode(module, hex_bytes)
                self.assertEqual((row.op, row.a, row.b), (op, dest, ("x", 2)))
            # Bare 0F E0/E3 are the unmodelled MMX forms.
            for hex_bytes in ("0fe0ca", "0fe3ca"):
                with self.assertRaises(module.EvidenceError):
                    decode(module, hex_bytes)
            # Sibling PINSRW still decodes in both tools.
            self.assertEqual(decode(module, "660fc4ca03").op, "pinsrw")

    def test_execute_rounded_unsigned_average(self):
        for module in MODULES:
            # Every byte pair sums to 255, so (a + b + 1) >> 1 == 128.
            machine = run(module, "660fe0ca", LEFT, RIGHT)
            self.assertEqual(machine.xmm[1].to_bytes(16, "little"),
                             b"\x80" * 16)
            # Word lanes: 0x0000/0xffff -> 0x8000, 0x0001/0x0002 -> 0x0002
            # (rounding up), 0xff00/0x00ff -> 0x8000, rest zero.
            left = (0x0000).to_bytes(2, "little") + (0x0001).to_bytes(2, "little") \
                + (0xFF00).to_bytes(2, "little") + b"\x00" * 10
            right = (0xFFFF).to_bytes(2, "little") + (0x0002).to_bytes(2, "little") \
                + (0x00FF).to_bytes(2, "little") + b"\x00" * 10
            machine = run(module, "660fe3ca", left, right)
            words = [int.from_bytes(machine.xmm[1].to_bytes(16, "little")[i:i + 2],
                                    "little") for i in range(0, 16, 2)]
            self.assertEqual(words[:3], [0x8000, 0x0002, 0x8000])
            self.assertTrue(machine.cf and machine.zf and machine.sf)
            self.assertFalse(machine.of or machine.pf)


if __name__ == "__main__":
    unittest.main()
