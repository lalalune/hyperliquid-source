import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import mid_market_order_builder_115  # noqa: E402
import order_price_shape_115  # noqa: E402

MODULES = (mid_market_order_builder_115, order_price_shape_115)
# Destination data bytes are 0x00..0x0f (little-endian lane order).
DATA = int.from_bytes(bytes(range(16)), "little")


def decode(module, hex_bytes):
    data = bytes.fromhex(hex_bytes) + b"\x00" * 8
    return module.decode(lambda va, count: data[:count], 0)


class FakeMemory:
    def __init__(self, mask):
        self.mask = mask

    def bytes_at(self, address, count):
        assert address == 0x4000 and count == 16
        return self.mask.to_bytes(16, "little")


def run(module, hex_bytes, mask, memory_mask=False):
    row = decode(module, hex_bytes)
    machine = module.Machine.__new__(module.Machine)
    machine.regs = [0] * 16
    machine.regs[1] = 0x4000
    machine.xmm = [0] * 16
    machine.xmm[0] = DATA
    machine.xmm[1] = mask
    machine.memory = FakeMemory(mask) if memory_mask else None
    machine.cf = machine.zf = machine.sf = True
    machine.of = machine.pf = True
    machine.step(row)
    return row, machine


class PshufbTests(unittest.TestCase):
    def test_decode_and_reject_invalid_forms(self):
        cases = {"660f3800c1": ("x", 0),    # pshufb xmm0, xmm1
                 "66440f3800c1": ("x", 8),  # REX.R: xmm8
                 "660f380001": ("x", 0)}    # pshufb xmm0, [rcx]
        for module in MODULES:
            for hex_bytes, dest in cases.items():
                row = decode(module, hex_bytes)
                self.assertEqual((row.op, row.a), ("pshufb", dest),
                                 (module.__name__, hex_bytes))
            self.assertEqual(decode(module, "66410f3800c1").b, ("x", 9))
            # PSHUFB requires the 66 prefix and no F2/F3; other
            # 0F38 opcodes stay undecodable.
            for hex_bytes in ("0f3800c1", "f2660f3800c1",
                              "f3660f3800c1", "660f3801c1"):
                with self.assertRaises(module.EvidenceError,
                                       msg=(module.__name__, hex_bytes)):
                    decode(module, hex_bytes)
            # Neighbouring shuffles still decode.
            self.assertEqual(decode(module, "660f70c11b").op, "pshufd")
            self.assertEqual(decode(module, "f20f70c11b").op, "pshuflw")

    def test_shuffle_zeroing_and_flags(self):
        reverse = int.from_bytes(bytes(range(15, -1, -1)), "little")
        zeroing = int.from_bytes(
            bytes([0x80, 0xFF, 0x8F, 0x7F] + [0x00] * 12), "little")
        for module in MODULES:
            _, machine = run(module, "660f3800c1", reverse)
            self.assertEqual(machine.xmm[0],
                             int.from_bytes(bytes(range(15, -1, -1)),
                                            "little"),
                             module.__name__)
            # High-bit mask bytes zero their lane; 0x7f selects
            # data byte 15 (only the low nibble indexes).
            _, machine = run(module, "660f3800c1", zeroing)
            self.assertEqual(machine.xmm[0] & 0xFFFFFFFF, 0x0F000000,
                             module.__name__)
            self.assertEqual(machine.xmm[0] >> 32, 0, module.__name__)
            # Memory control mask, EFLAGS untouched.
            _, machine = run(module, "660f380001", reverse,
                             memory_mask=True)
            self.assertEqual(machine.xmm[0], reverse, module.__name__)
            self.assertTrue(machine.cf and machine.zf and machine.sf
                            and machine.of and machine.pf)


if __name__ == "__main__":
    unittest.main()
