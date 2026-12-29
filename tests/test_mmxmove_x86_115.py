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


def run(raw, xmm0=0, xmm1=0, regs=None, xmm2=0):
    machine = x86_115.Machine(None)
    machine.xmm[0] = xmm0
    machine.xmm[1] = xmm1
    machine.xmm[2] = xmm2
    for reg, value in (regs or {}).items():
        machine.regs[reg] = value
    machine.step(x86_115.decode(window(raw), 0))
    return machine


def f32(value):
    return struct.unpack("<I", struct.pack("<f", value))[0]


def f64(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]


def lanes(*values):
    return sum(value << (32 * index)
               for index, value in enumerate(values))


def halts(case, raw, size):
    row = x86_115.decode(window(raw), 0)
    case.assertEqual(row.size, size)
    with case.assertRaises(x86_115.Halt):
        x86_115.Machine(None).step(row)


class MmxmoveTests(unittest.TestCase):
    def test_decode_and_halt(self):
        halts(self, [0x0F, 0x0E], 2)              # femms
        halts(self, [0x0F, 0x0F, 0xC1, 0xBF], 4)  # pavgusb mm0, mm1
        # Plain 0F 6F/7F are MOVQ mm, not 128-bit movx: these
        # used to step copying 16 bytes.
        halts(self, [0x0F, 0x6F, 0xC1], 3)        # movq mm0, mm1
        halts(self, [0x0F, 0x7F, 0x00], 3)        # movq [rax], mm0
        halts(self, [0x0F, 0xE7, 0x00], 3)        # movntq [rax], mm0
        halts(self, [0x0F, 0xF7, 0xC1], 3)        # maskmovq mm0, mm1
        halts(self, [0xF3, 0x0F, 0xD6, 0xC1], 4)  # movq2dq xmm0, mm1
        halts(self, [0xF2, 0x0F, 0xD6, 0xC1], 4)  # movdq2q mm0, xmm1

    def test_movdqa_unchanged(self):
        # 66 0f 6f c1: movdqa xmm0, xmm1 still steps as movx.
        m = run([0x66, 0x0F, 0x6F, 0xC1], xmm1=0x1122334455667788)
        self.assertEqual(m.xmm[0], 0x1122334455667788)


if __name__ == "__main__":
    unittest.main()
