import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import x86_115  # noqa: E402


def decode(data):
    return x86_115.decode(lambda va, n: data + bytes(16), 0x1000)


def run_op(data, left, right):
    machine = x86_115.Machine(None)
    machine.xmm[0] = left
    machine.xmm[1] = right
    machine.step(decode(data))
    return machine.xmm[0]


class PackedMinMaxTests(unittest.TestCase):
    """66 0F DA/DE/EA/EE PMINUB/PMAXUB/PMINSW/PMAXSW were
    undecodable; byte forms are unsigned, word forms signed."""

    def test_byte_unsigned(self):
        left = int.from_bytes(bytes([0, 200, 255, 7] * 4), "little")
        right = int.from_bytes(bytes([1, 100, 254, 7] * 4), "little")
        self.assertEqual(run_op(bytes([0x66, 0x0F, 0xDA, 0xC1]), left, right),
                         int.from_bytes(bytes([0, 100, 254, 7] * 4), "little"))
        self.assertEqual(run_op(bytes([0x66, 0x0F, 0xDE, 0xC1]), left, right),
                         int.from_bytes(bytes([1, 200, 255, 7] * 4), "little"))

    def test_word_signed(self):
        def pack(words):
            return sum((w & 0xFFFF) << (16 * i) for i, w in enumerate(words))
        left = pack([-5, 300, -32768, 0] * 2)
        right = pack([5, -300, 32767, -1] * 2)
        self.assertEqual(run_op(bytes([0x66, 0x0F, 0xEA, 0xC1]), left, right),
                         pack([-5, -300, -32768, -1] * 2))
        self.assertEqual(run_op(bytes([0x66, 0x0F, 0xEE, 0xC1]), left, right),
                         pack([5, 300, 32767, 0] * 2))


if __name__ == "__main__":
    unittest.main()
