"""HADDPD/HSUBPD in the shared x86 interpreter (#115).

``tools/x86_115.py`` steps the packed-double arithmetic family but
not the horizontal forms HADDPD/HSUBPD (66 0F 7C/7D), so they were
undecodable. HADDPD writes ``[a0+a1, b0+b1]`` and HSUBPD writes
``[a0-a1, b0-b1]`` for destination ``a`` and source ``b``.
"""
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115  # noqa: E402


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


def step(raw, setup):
    machine = x86_115.Machine(None)
    setup(machine)
    machine.step(x86_115.decode(window(raw), 0))
    return machine


def lanes(machine):
    return (x86_115.to_float(machine.xmm[0] & x86_115.MASK[8]),
            x86_115.to_float(machine.xmm[0] >> 64))


def setup(m):
    m.xmm[0] = x86_115.to_bits(1.5) | x86_115.to_bits(2.5) << 64
    m.xmm[1] = x86_115.to_bits(10.0) | x86_115.to_bits(-4.0) << 64


class HaddpdTests(unittest.TestCase):
    def test_haddpd(self):
        # 66 0f 7c c1: haddpd xmm0, xmm1
        self.assertEqual(lanes(step([0x66, 0x0F, 0x7C, 0xC1], setup)),
                         (4.0, 6.0))

    def test_hsubpd(self):
        # 66 0f 7d c1: hsubpd xmm0, xmm1
        self.assertEqual(lanes(step([0x66, 0x0F, 0x7D, 0xC1], setup)),
                         (-1.0, 14.0))


if __name__ == "__main__":
    unittest.main()
