import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import re015_rmp_vecdeque_u64_115 as target  # noqa: E402


BASE = 0x1000
DATA = 0x2000_0000


class FakeImage:
    relative = {}

    def __init__(self, code):
        self.raw = bytes(code) + b"\x90" * 32

    def code(self, va, size):
        return self.raw[va - BASE:va - BASE + size]


def machine(code):
    return target.Machine(FakeImage(code))

class SseAlignmentTests(unittest.TestCase):
    def step(self, code, offset):
        m = machine(code)
        m.add_region(DATA, 0x20, bytes(range(0x20)))
        m.regs[7] = DATA + offset
        m.step(BASE)
        return m.xmm[0]

    def expect(self, offset):
        return int.from_bytes(bytes(range(offset, offset + 16)), "little")

    def test_misaligned_movaps_and_xorps_are_refused(self):
        for code in (b"\x0f\x28\x07", b"\x0f\x57\x07"):
            for offset in (1, 8, 15):
                with self.assertRaises(target.ToolError, msg=(code.hex(), offset)):
                    self.step(code, offset)

    def test_aligned_and_unaligned_forms_still_load(self):
        self.assertEqual(self.step(b"\x0f\x28\x07", 16), self.expect(16))
        self.assertEqual(self.step(b"\x0f\x57\x07", 16), self.expect(16))
        self.assertEqual(self.step(b"\x0f\x10\x07", 1), self.expect(1))  # movups


if __name__ == "__main__":
    unittest.main()
