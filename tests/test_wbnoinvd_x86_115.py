import pathlib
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


class WbnoinvdTests(unittest.TestCase):
    def test_decode_and_step(self):
        # f3 0f 09: wbnoinvd
        raw = [0xF3, 0x0F, 0x09]
        self.assertEqual(x86_115.decode(window(raw), 0).op, "wbnoinvd")
        machine = run(raw, regs={x86_115.RAX: 7})
        self.assertEqual(machine.regs[x86_115.RAX], 7)

    def test_plain_wbinvd_rejected(self):
        with self.assertRaises(x86_115.EvidenceError):
            x86_115.decode(window([0x0F, 0x09]), 0)


if __name__ == "__main__":
    unittest.main()
