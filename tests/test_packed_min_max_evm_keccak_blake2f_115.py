import pathlib
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import evm_blake2f_compress115  # noqa: E402
import evm_keccak_ripemd_115  # noqa: E402

MODULES = (evm_keccak_ripemd_115, evm_blake2f_compress115)
OPS = ("pminsb", "pminsd", "pminuw", "pminud",
       "pmaxsb", "pmaxsd", "pmaxuw", "pmaxud")


def decode(module, hex_bytes):
    data = bytes.fromhex(hex_bytes) + b"\x00" * 8
    return module.decode(lambda va, count: data[:count], 0)


def run(module, code, left, right):
    machine = module.Machine.__new__(module.Machine)
    machine.regs = [0] * 16
    machine.xmm = [0] * 16
    machine.xmm[1] = left
    machine.xmm[2] = right
    machine.step(decode(module, code))
    return machine.xmm[1]


def packed(fmt, values):
    return int.from_bytes(struct.pack(fmt, *values), "little")


class PackedMinMaxTests(unittest.TestCase):
    def test_decode_register_memory_and_extended(self):
        for module in MODULES:
            for index, op in enumerate(OPS):
                row = decode(module, "660f38%02xca" % (0x38 + index))
                self.assertEqual((row.op, row.size, row.width, row.a, row.b),
                                 (op, 5, 16, ("x", 1), ("x", 2)))
            row = decode(module, "660f383818")  # pminsb xmm3, [rax]
            self.assertEqual((row.size, row.a), (5, ("x", 3)))
            self.assertEqual(row.b[0], "m")
            row = decode(module, "66450f383fca")  # REX.R + REX.B
            self.assertEqual((row.size, row.a, row.b), (6, ("x", 9), ("x", 10)))
            # The 66 prefix is mandatory; F2/F3 forms are not min/max.
            for bad in ("0f3838ca", "f20f3839ca", "f3660f383fca"):
                with self.assertRaises(module.EvidenceError):
                    decode(module, bad)

    def test_execute_signed_and_unsigned_lanes(self):
        for module in MODULES:
            # Signed bytes: -128 < 127 and -1 < 1, unlike unsigned.
            left = int.from_bytes(
                bytes([0x80, 0xFF, 0x10, 0x7F] + [0x10] * 12), "little")
            right = int.from_bytes(
                bytes([0x7F, 0x01, 0x20, 0x80] + [0x20] * 12), "little")
            self.assertEqual(
                run(module, "660f3838ca", left, right),
                int.from_bytes(
                    bytes([0x80, 0xFF, 0x10, 0x80] + [0x10] * 12), "little"))
            self.assertEqual(
                run(module, "660f383cca", left, right),
                int.from_bytes(
                    bytes([0x7F, 0x01, 0x20, 0x7F] + [0x20] * 12), "little"))
            # Unsigned words: 0x8000 > 0x7FFF and 0xFFFF is the maximum.
            left = packed("<8H", [0x8000, 0xFFFF, 0x10, 0x7FFF] + [0x10] * 4)
            right = packed("<8H", [0x7FFF, 0x0001, 0x20, 0x8000] + [0x20] * 4)
            self.assertEqual(
                run(module, "660f383aca", left, right),
                packed("<8H", [0x7FFF, 0x0001, 0x10, 0x7FFF] + [0x10] * 4))
            self.assertEqual(
                run(module, "660f383eca", left, right),
                packed("<8H", [0x8000, 0xFFFF, 0x20, 0x8000] + [0x20] * 4))
            # Dwords: signed and unsigned disagree on the sign-bit lanes.
            left = packed("<4I", [0x80000000, 0xFFFFFFFF, 0x10, 0x7FFFFFFF])
            right = packed("<4I", [0x7FFFFFFF, 0x00000001, 0x20, 0x80000000])
            self.assertEqual(
                run(module, "660f3839ca", left, right),
                packed("<4I", [0x80000000, 0xFFFFFFFF, 0x10, 0x80000000]))
            self.assertEqual(
                run(module, "660f383dca", left, right),
                packed("<4I", [0x7FFFFFFF, 0x00000001, 0x20, 0x7FFFFFFF]))
            self.assertEqual(
                run(module, "660f383bca", left, right),
                packed("<4I", [0x7FFFFFFF, 0x00000001, 0x10, 0x7FFFFFFF]))
            self.assertEqual(
                run(module, "660f383fca", left, right),
                packed("<4I", [0x80000000, 0xFFFFFFFF, 0x20, 0x80000000]))


if __name__ == "__main__":
    unittest.main()
