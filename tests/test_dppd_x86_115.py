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


class DppdTests(unittest.TestCase):
    def test_full_dot_broadcast_both(self):
        # 66 0f 3a 41 c1 33: dppd xmm0, xmm1, 0x33
        got = run([0x66, 0x0F, 0x3A, 0x41, 0xC1, 0x33],
                  doubles(2.0, 3.0), doubles(4.0, 5.0)).xmm[0]
        self.assertEqual(got, doubles(23.0, 23.0))

    def test_select_and_broadcast_mask(self):
        # imm8 0x22: only the high product, broadcast to the high lane
        got = run([0x66, 0x0F, 0x3A, 0x41, 0xC1, 0x22],
                  doubles(2.0, 3.0), doubles(4.0, 5.0)).xmm[0]
        self.assertEqual(got, doubles(0.0, 15.0))
        # imm8 0x11 with a NaN in the unselected high lane: the
        # unselected product counts as zero and does not propagate
        left = doubles(2.0, 0.0) | 0x7FF8000000000001 << 64
        got = run([0x66, 0x0F, 0x3A, 0x41, 0xC1, 0x11],
                  left, doubles(4.0, 5.0)).xmm[0]
        self.assertEqual(got, doubles(8.0, 0.0))


if __name__ == "__main__":
    unittest.main()
