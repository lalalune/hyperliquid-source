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


class RexignTests(unittest.TestCase):
    def test_ignored_rex(self):
        # 48 48 89 d8: the first REX is ignored, the second is
        # effective, so this is a 64-bit mov rax, rbx.
        m = run([0x48, 0x48, 0x89, 0xD8],
                regs={3: 0x1122334455667788})
        self.assertEqual(m.regs[0], 0x1122334455667788)
        # 48 66 89 d8: REX before a legacy prefix is ignored
        # and the 66 applies, so this is mov ax, bx.
        m = run([0x48, 0x66, 0x89, 0xD8],
                regs={0: 0xFFFFFFFFFFFF0000, 3: 7})
        self.assertEqual(m.regs[0], 0xFFFFFFFFFFFF0007)
        # 49 48 89 d8: only the last REX counts (no REX.B), so
        # the destination is rax, not r8.
        m = run([0x49, 0x48, 0x89, 0xD8], regs={3: 9})
        self.assertEqual((m.regs[0], m.regs[8]), (9, 0))


if __name__ == "__main__":
    unittest.main()
