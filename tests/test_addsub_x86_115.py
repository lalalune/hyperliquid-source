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


class AddSubTests(unittest.TestCase):
    def test_addsubps_alternates(self):
        # f2 0f d0 c1: addsubps xmm0, xmm1
        got = run([0xF2, 0x0F, 0xD0, 0xC1],
                  singles(5.0, 1.5, -2.0, 0.0),
                  singles(2.0, 0.5, 2.0, 1.0)).xmm[0]
        self.assertEqual(got, singles(3.0, 2.0, -4.0, 1.0))

    def test_addsubpd_low_sub_high_add(self):
        # 66 0f d0 c1: addsubpd xmm0, xmm1
        got = run([0x66, 0x0F, 0xD0, 0xC1],
                  doubles(5.0, 1.5), doubles(2.0, 0.5)).xmm[0]
        self.assertEqual(got, doubles(3.0, 2.0))

    def test_plain_and_f3_forms_rejected(self):
        for raw in ([0x0F, 0xD0, 0xC1], [0xF3, 0x0F, 0xD0, 0xC1]):
            with self.assertRaises(x86_115.EvidenceError):
                x86_115.decode(window(raw), 0)


if __name__ == "__main__":
    unittest.main()
