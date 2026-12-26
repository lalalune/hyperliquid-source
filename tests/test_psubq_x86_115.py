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


class PsubqTests(unittest.TestCase):
    """66 0F FB PSUBQ was undecodable although PADDQ (66 0F D4)
    decodes; each qword lane wraps independently."""

    def test_psubq(self):
        left = (5 << 64) | 3
        right = (7 << 64) | 10
        self.assertEqual(run_op(bytes([0x66, 0x0F, 0xFB, 0xC1]), left, right),
                         ((5 - 7) & 0xFFFFFFFFFFFFFFFF) << 64 | ((3 - 10) & 0xFFFFFFFFFFFFFFFF))


if __name__ == "__main__":
    unittest.main()
