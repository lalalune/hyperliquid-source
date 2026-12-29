import pathlib
import struct
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115  # noqa: E402


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


def run(raw, xmm0=0, xmm1=0, regs=None):
    machine = x86_115.Machine(None)
    machine.xmm[0] = xmm0
    machine.xmm[1] = xmm1
    for reg, value in (regs or {}).items():
        machine.regs[reg] = value
    machine.step(x86_115.decode(window(raw), 0))
    return machine


def singles(*values):
    return sum(struct.unpack("<I", struct.pack("<f", value))[0] << (32 * index)
               for index, value in enumerate(values))


def doubles(*values):
    return sum(struct.unpack("<Q", struct.pack("<d", value))[0] << (64 * index)
               for index, value in enumerate(values))


class AddpsTests(unittest.TestCase):
    def test_packed_add(self):
        # 0f 58 c1: addps xmm0, xmm1
        got = run([0x0F, 0x58, 0xC1],
                  singles(1.0, 2.0, -3.0, 0.5),
                  singles(10.0, -2.0, 3.0, 0.25)).xmm[0]
        self.assertEqual(got, singles(11.0, 0.0, 0.0, 0.75))

    def test_nan_quieted_and_fresh_nan(self):
        got = run([0x0F, 0x58, 0xC1], 0x7F800001,
                  singles(1.0, 0, 0, 0)).xmm[0]
        self.assertEqual(got & 0xFFFFFFFF, 0x7FC00001)
        got = run([0x0F, 0x58, 0xC1],
                  singles(float("inf"), 0, 0, 0),
                  singles(float("-inf"), 0, 0, 0)).xmm[0]
        self.assertEqual(got & 0xFFFFFFFF, 0xFFC00000)


if __name__ == "__main__":
    unittest.main()
