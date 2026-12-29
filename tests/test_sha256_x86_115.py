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


class Sha256Tests(unittest.TestCase):
    def test_sha256rnds2(self):
        # 0f 38 cb d1: sha256rnds2 xmm2, xmm1 with W+K in XMM0;
        # C:D:G:H in the destination, A:B:E:F in the source, the
        # FIPS initial state and the "abc" first message dword.
        wk = lanes((0x61626380 + 0x428A2F98) & 0xFFFFFFFF, 0x71374491)
        got = run([0x0F, 0x38, 0xCB, 0xD1], wk,
                  lanes(0x9B05688C, 0x510E527F, 0xBB67AE85, 0x6A09E667),
                  xmm2=lanes(0x5BE0CD19, 0x1F83D9AB,
                             0xA54FF53A, 0x3C6EF372))
        self.assertEqual(got.xmm[2], 0x5A6AD9AD5D6AEBCD78CE7989FA2A4622)

    def test_sha256msg1_msg2(self):
        # 0f 38 cc/cd c1: the message-schedule halves.
        got = run([0x0F, 0x38, 0xCC, 0xC1],
                  lanes(0, 1, 2, 3), lanes(4, 5, 6, 7))
        self.assertEqual(got.xmm[0],
                         lanes(0x02004000, 0x04008001,
                               0x0600C002, 0x08010003))
        got = run([0x0F, 0x38, 0xCD, 0xC1],
                  lanes(0x10, 0x20, 0x30, 0x40), lanes(1, 2, 4, 8))
        self.assertEqual(got.xmm[0],
                         lanes(0x00028010, 0x00050020,
                               0x100A00D1, 0x20140182))


if __name__ == "__main__":
    unittest.main()
