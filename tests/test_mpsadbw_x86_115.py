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



class MpsadbwTests(unittest.TestCase):
    def test_imm0(self):
        # 66 0f 3a 42 c1 00: mpsadbw xmm0, xmm1, 0
        left = bytes(range(16))
        right = bytes([0, 0, 0, 0] + [9] * 12)
        got = run([0x66, 0x0F, 0x3A, 0x42, 0xC1, 0x00],
                  int.from_bytes(left, "little"),
                  int.from_bytes(right, "little")).xmm[0]
        want = sum(sum(left[j + k] for k in range(4)) << (16 * j)
                   for j in range(8))
        self.assertEqual(got, want)

    def test_imm_selects_offsets(self):
        # imm8 7: src1 base 4, src2 base 12
        left = bytes([10] * 16)
        right = bytes([0] * 12 + [13, 10, 7, 10])
        got = run([0x66, 0x0F, 0x3A, 0x42, 0xC1, 0x07],
                  int.from_bytes(left, "little"),
                  int.from_bytes(right, "little")).xmm[0]
        want = sum(6 << (16 * j) for j in range(8))
        self.assertEqual(got, want)


if __name__ == "__main__":
    unittest.main()
