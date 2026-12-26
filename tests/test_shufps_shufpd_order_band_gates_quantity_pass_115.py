import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import order_band_gates_115  # noqa: E402
import quantity_pass_x86_115  # noqa: E402

MODULES = (order_band_gates_115, quantity_pass_x86_115)
# Distinct 32-bit lanes: destination A0..A3, source B0..B3.
DST = sum((0xA0 + index) << (32 * index) for index in range(4))
SRC = sum((0xB0 + index) << (32 * index) for index in range(4))


def decode(module, hex_bytes):
    data = bytes.fromhex(hex_bytes) + b"\x00" * 8
    return module.decode(lambda va, count: data[:count], 0)


class FakeMemory:
    def bytes_at(self, address, count):
        assert address == 0x4000 and count == 16
        return SRC.to_bytes(16, "little")


def run(module, hex_bytes, memory_source=False):
    row = decode(module, hex_bytes)
    machine = module.Machine.__new__(module.Machine)
    machine.regs = [0] * 16
    machine.regs[2] = 0x4000
    machine.xmm = [0] * 16
    machine.xmm[1] = DST
    machine.xmm[2] = SRC
    machine.memory = FakeMemory() if memory_source else None
    machine.cf = machine.zf = machine.sf = True
    machine.of = machine.pf = machine.af = False
    machine.step(row)
    return row, machine


def lanes(value):
    return [(value >> (32 * index)) & 0xFFFFFFFF for index in range(4)]


class ShufpsShufpdTests(unittest.TestCase):
    def test_decode_and_reject_invalid_forms(self):
        for module in MODULES:
            row = decode(module, "0fc6ca1b")
            self.assertEqual((row.op, row.a, row.b, row.size, row.target),
                             ("shufps", ("x", 1), ("x", 2), 4, 0x1B),
                             module.__name__)
            row = decode(module, "660fc6ca01")
            self.assertEqual((row.op, row.a, row.b, row.size, row.target),
                             ("shufpd", ("x", 1), ("x", 2), 5, 1),
                             module.__name__)
            self.assertEqual(decode(module, "440fc6ca1b").a, ("x", 9))
            self.assertEqual(decode(module, "410fc6d01b").b, ("x", 8))
            self.assertEqual(decode(module, "0fc60a1b").a, ("x", 1))
            # F2/F3 are not valid prefixes for 0F C6; the 0F 70
            # shuffle sibling keeps its own mnemonic.
            for bad in ("f20fc6ca1b", "f30fc6ca1b",
                        "66f20fc6ca01", "66f30fc6ca01",
                        # Mirror orders: this decoder family treats
                        # F2/F3 as winning over 66 in either order
                        # (boolean prefix model shared with x86_115),
                        # so 66-last forms refuse too.
                        "f2660fc6ca01", "f3660fc6ca01"):
                with self.assertRaises(module.EvidenceError,
                                       msg=(module.__name__, bad)):
                    decode(module, bad)
            self.assertEqual(decode(module, "660f70ca1b").op, "pshufd")

    def test_execute_shufps_selects_dest_low_source_high(self):
        for module in MODULES:
            # imm 0x1B = 00 01 10 11: lanes A3, A2, B1, B0.
            _, machine = run(module, "0fc6ca1b")
            self.assertEqual(lanes(machine.xmm[1]),
                             [0xA3, 0xA2, 0xB1, 0xB0], module.__name__)
            self.assertEqual(machine.xmm[2], SRC, module.__name__)
            # imm 0xE4 = 11 10 01 00: lanes A0, A1, B2, B3.
            _, machine = run(module, "0fc6cae4")
            self.assertEqual(lanes(machine.xmm[1]),
                             [0xA0, 0xA1, 0xB2, 0xB3], module.__name__)
            # Self-shuffle and memory source.
            _, machine = run(module, "0fc6c91b")
            self.assertEqual(lanes(machine.xmm[1]),
                             [0xA3, 0xA2, 0xA1, 0xA0], module.__name__)
            _, machine = run(module, "0fc60a1b", memory_source=True)
            self.assertEqual(lanes(machine.xmm[1]),
                             [0xA3, 0xA2, 0xB1, 0xB0], module.__name__)
            self.assertTrue(machine.cf and machine.zf and machine.sf)
            self.assertFalse(machine.of or machine.pf or machine.af)

    def test_execute_shufpd_selects_64_bit_lanes(self):
        for module in MODULES:
            # imm bit 0 picks the destination qword, bit 1 the
            # source qword; other imm bits are ignored.
            for imm, expected in ((0, [0xA0, 0xA1, 0xB0, 0xB1]),
                                  (1, [0xA2, 0xA3, 0xB0, 0xB1]),
                                  (2, [0xA0, 0xA1, 0xB2, 0xB3]),
                                  (3, [0xA2, 0xA3, 0xB2, 0xB3]),
                                  (0xFF, [0xA2, 0xA3, 0xB2, 0xB3])):
                _, machine = run(module, "660fc6ca%02x" % imm)
                self.assertEqual(lanes(machine.xmm[1]), expected,
                                 (module.__name__, imm))
                self.assertEqual(machine.xmm[2], SRC, module.__name__)
            _, machine = run(module, "660fc60a03", memory_source=True)
            self.assertEqual(lanes(machine.xmm[1]),
                             [0xA2, 0xA3, 0xB2, 0xB3], module.__name__)


if __name__ == "__main__":
    unittest.main()
