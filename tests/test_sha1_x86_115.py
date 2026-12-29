import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115  # noqa: E402


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


def run(raw, xmm0=0, xmm1=0, regs=None, xmm2=0):
    machine = x86_115.Machine(None)
    machine.xmm[0] = xmm0
    machine.xmm[1] = xmm1
    machine.xmm[2] = xmm2
    for reg, value in (regs or {}).items():
        machine.regs[reg] = value
    machine.step(x86_115.decode(window(raw), 0))
    return machine


def lanes(*values):
    # values are dwords low-to-high
    return sum(value << (32 * index)
               for index, value in enumerate(values))


class Sha1Tests(unittest.TestCase):
    def test_sha1rnds4(self):
        # 0f 3a cc c1 00: sha1rnds4 xmm0, xmm1, 0 with the FIPS
        # initial A:B:C:D state and W0+E:W1:W2:W3 where W0 is the
        # "abc" padding dword 0x61626380 and W1..W3 are 1, 2, 3.
        got = run([0x0F, 0x3A, 0xCC, 0xC1, 0x00],
                  lanes(0x10325476, 0x98BADCFE, 0xEFCDAB89, 0x67452301),
                  lanes(3, 2, 1, (0xC3D2E1F0 + 0x61626380) & 0xFFFFFFFF))
        self.assertEqual(got.xmm[0], 0xCDD8E55EA1390F2AA26414DBC045BF0C)

    def test_sha1nexte(self):
        # 0f 38 c8 c1: sha1nexte xmm0, xmm1 adds ROL30(A) to the
        # top source dword and copies the other three.
        got = run([0x0F, 0x38, 0xC8, 0xC1],
                  lanes(0, 0, 0, 0x67452301), lanes(7, 6, 5, 4))
        self.assertEqual(got.xmm[0], 0x59D148C4000000050000000600000007)

    def test_sha1msg1_msg2(self):
        # 0f 38 c9/ca c1: the message-schedule halves.
        got = run([0x0F, 0x38, 0xC9, 0xC1],
                  lanes(3, 2, 1, 0), lanes(7, 6, 5, 4))
        self.assertEqual(got.xmm[0], lanes(6, 6, 2, 2))
        got = run([0x0F, 0x38, 0xCA, 0xC1],
                  lanes(0x10, 0x20, 0x30, 0x40), lanes(1, 2, 4, 8))
        self.assertEqual(got.xmm[0], lanes(0x130, 0x42, 0x64, 0x88))


if __name__ == "__main__":
    unittest.main()
