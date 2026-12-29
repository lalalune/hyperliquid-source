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



def dwords(*values):
    return sum((value & 0xFFFFFFFF) << (32 * index) for index, value in enumerate(values))


class PackusdwTests(unittest.TestCase):
    def test_saturates_to_unsigned_words(self):
        # 66 0f 38 2b c1: packusdw xmm0, xmm1
        got = run([0x66, 0x0F, 0x38, 0x2B, 0xC1],
                  dwords(0, 100, -1, 70000),
                  dwords(65535, 65536, -70000, 42)).xmm[0]
        want = sum(value << (16 * index) for index, value in
                   enumerate([0, 100, 0, 0xFFFF, 0xFFFF, 0xFFFF, 0, 42]))
        self.assertEqual(got, want)


if __name__ == "__main__":
    unittest.main()
