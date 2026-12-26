import pathlib
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import mid_market_order_builder_115  # noqa: E402
import order_band_gates_115  # noqa: E402

MODULES = (mid_market_order_builder_115, order_band_gates_115)


def decode(module, hex_bytes):
    data = bytes.fromhex(hex_bytes) + b"\x00" * 8
    return module.decode(lambda va, count: data[:count], 0)


def ps(*values):
    return int.from_bytes(struct.pack("<4f", *values), "little")


def pd(*values):
    return int.from_bytes(struct.pack("<2d", *values), "little")


class FakeMemory:
    def __init__(self, value):
        self.value = value

    def bytes_at(self, address, count):
        assert address == 0x4000 and count == 16
        return self.value.to_bytes(16, "little")


def run(module, hex_bytes, dst, src, memory_source=False):
    row = decode(module, hex_bytes)
    machine = module.Machine.__new__(module.Machine)
    machine.regs = [0] * 16
    machine.regs[0] = 0x4000
    machine.xmm = [0] * 16
    machine.xmm[1] = dst
    machine.xmm[0] = src
    machine.memory = FakeMemory(src) if memory_source else None
    machine.cf = machine.zf = machine.sf = True
    machine.of = machine.pf = machine.af = False
    machine.step(row)
    return machine


class AddsubTests(unittest.TestCase):
    def test_decode_and_reject_invalid_forms(self):
        for module in MODULES:
            for hex_bytes, op, size in (
                    ("f20fd0c8", "addsubps", 4),
                    ("660fd0c8", "addsubpd", 4),
                    ("f2440fd0c8", "addsubps", 5),
                    ("f20fd008", "addsubps", 4),
                    # 66 wins when both mandatory prefixes appear.
                    ("f2660fd0c8", "addsubpd", 5),
                    ("66f20fd0c8", "addsubpd", 5)):
                row = decode(module, hex_bytes)
                self.assertEqual((row.op, row.a, row.size),
                                 (op, ("x", 9 if "44" in hex_bytes else 1), size),
                                 (module.__name__, hex_bytes))
            self.assertEqual(decode(module, "f20fd0c8").b, ("x", 0))
            # Bare 0F D0 and the F3 form are not ADDSUBPS/PD; the
            # subpd/sqrtps siblings keep their own mnemonics.
            for bad in ("0fd0c8", "f30fd0c8", "f3660fd0c8"):
                with self.assertRaises(module.EvidenceError,
                                       msg=(module.__name__, bad)):
                    decode(module, bad)
            self.assertEqual(decode(module, "660f5cc8").op, "subpd")
            self.assertEqual(decode(module, "0f51c8").op, "sqrtps")

    def test_execute_alternating_sub_add(self):
        for module in MODULES:
            # Native-verified: even lanes subtract, odd lanes add.
            machine = run(module, "f20fd0c8", ps(10, 10, 10, 10),
                          ps(1, 2, 3, 4))
            self.assertEqual(machine.xmm[1], ps(9, 12, 7, 14),
                             module.__name__)
            machine = run(module, "660fd0c8", pd(10, 10), pd(1, 2))
            self.assertEqual(machine.xmm[1], pd(9, 12), module.__name__)
            machine = run(module, "660fd008", pd(10, 10), pd(1, 2),
                          memory_source=True)
            self.assertEqual(machine.xmm[1], pd(9, 12), module.__name__)
            self.assertTrue(machine.cf and machine.zf and machine.sf)
            self.assertFalse(machine.of or machine.pf or machine.af)
            # Signalling NaNs are quieted with payload kept
            # (native: 7f800001 -> 7fc00001, 7ff0...1 -> 7ff8...1),
            # and single-precision overflow saturates to infinity.
            snan_ps = 0x7F800001 | (0x3F800000 << 32) | \
                (0x3F800000 << 64) | (0x3F800000 << 96)
            src_ps = 0x3F800000 | (0x7F800001 << 32) | \
                (0x3F800000 << 64) | (0x3F800000 << 96)
            machine = run(module, "f20fd0c8", snan_ps, src_ps)
            self.assertEqual(machine.xmm[1] & 0xFFFFFFFF, 0x7FC00001)
            self.assertEqual((machine.xmm[1] >> 32) & 0xFFFFFFFF,
                             0x7FC00001)
            big = ps(3e38, 3e38, -3e38, -3e38)
            machine = run(module, "f20fd0c8", big, big)
            self.assertEqual(machine.xmm[1], ps(0.0, float("inf"), 0.0,
                                                float("-inf")))
            snan_pd = 0x7FF0000000000001 | (0x3FF0000000000000 << 64)
            src_pd = 0x3FF0000000000000 | (0x7FF0000000000001 << 64)
            machine = run(module, "660fd0c8", snan_pd, src_pd)
            self.assertEqual(machine.xmm[1] & ((1 << 64) - 1),
                             0x7FF8000000000001)
            self.assertEqual(machine.xmm[1] >> 64, 0x7FF8000000000001)


if __name__ == "__main__":
    unittest.main()
