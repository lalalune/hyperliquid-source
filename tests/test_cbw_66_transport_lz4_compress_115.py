import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import transport_lz4_compress_115 as target  # noqa: E402


def run(code, rax):
    row = target.decode(lambda va, n: code.ljust(n, b"\x90"), 0x1000)
    machine = target.Machine(None)
    machine.regs[target.RAX] = rax
    machine.step(row)
    return row, machine.regs[target.RAX]


class Cbw66Tests(unittest.TestCase):
    def test_66_98_is_cbw_preserving_upper_bits(self):
        # 66 98 = CBW: sign-extend AL into AX, bits 63:16 unchanged.
        row, rax = run(b"\x66\x98", 0x123456789ABCDE80)
        self.assertEqual(row.op, "cbw")
        self.assertEqual(rax, 0x123456789ABCFF80)
        row, rax = run(b"\x66\x98", 0x123456789ABCDE7F)
        self.assertEqual(rax, 0x123456789ABC007F)

    def test_98_and_48_98_unchanged(self):
        row, rax = run(b"\x98", 0x123456789ABCDE80)
        self.assertEqual((row.op, rax), ("cwde", 0xFFFFDE80))
        row, rax = run(b"\x48\x98", 0x123456789ABCDE80)
        self.assertEqual((row.op, rax), ("cdqe", 0xFFFFFFFF9ABCDE80))


if __name__ == "__main__":
    unittest.main()
