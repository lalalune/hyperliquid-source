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


class HaddPsTests(unittest.TestCase):
    def test_haddps_horizontal(self):
        # f2 0f 7c c1: haddps xmm0, xmm1
        got = run([0xF2, 0x0F, 0x7C, 0xC1],
                  singles(1.0, 2.0, 3.0, 4.0),
                  singles(10.0, 20.0, 30.0, 40.0)).xmm[0]
        self.assertEqual(got, singles(3.0, 7.0, 30.0, 70.0))

    def test_hsubps_horizontal_and_nan(self):
        # f2 0f 7d c1: hsubps xmm0, xmm1
        got = run([0xF2, 0x0F, 0x7D, 0xC1],
                  singles(5.0, 2.0, 1.0, 4.0),
                  singles(10.0, 1.0, 30.0, 40.0)).xmm[0]
        self.assertEqual(got, singles(3.0, -3.0, 9.0, -10.0))
        # an SNaN lane is quieted, payload kept
        got = run([0xF2, 0x0F, 0x7C, 0xC1], 0x7F800001,
                  singles(1.0, 0, 0, 0)).xmm[0]
        self.assertEqual(got & 0xFFFFFFFF, 0x7FC00001)

    def test_plain_forms_rejected(self):
        for raw in ([0x0F, 0x7C, 0xC1], [0x0F, 0x7D, 0xC1]):
            with self.assertRaises(x86_115.EvidenceError):
                x86_115.decode(window(raw), 0)


if __name__ == "__main__":
    unittest.main()
