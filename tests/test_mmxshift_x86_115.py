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


class MmxshiftTests(unittest.TestCase):
    def test_decode_and_halt(self):
        halts(self, [0x0F, 0x70, 0xC1, 0x1B], 4)  # pshufw mm0, mm1, 0x1b
        halts(self, [0x0F, 0x71, 0xD0, 0x02], 4)  # psrlw mm0, 2
        halts(self, [0x0F, 0x73, 0xF0, 0x02], 4)  # psllq mm0, 2
        halts(self, [0x0F, 0xC4, 0xC1, 0x02], 4)  # pinsrw mm0, ecx, 2
        halts(self, [0x0F, 0xC5, 0xC1, 0x02], 4)  # pextrw eax, mm1, 2
        halts(self, [0x0F, 0xD1, 0xC1], 3)        # psrlw mm0, mm1
        halts(self, [0x0F, 0xD7, 0xC1], 3)        # pmovmskb eax, mm1
        halts(self, [0x0F, 0x6E, 0xC1], 3)        # movd mm0, ecx
        halts(self, [0x0F, 0x7E, 0x08], 3)        # movd [rax], mm1

    def test_invalid_forms_rejected(self):
        # 0F 73 /3 is PSRLDQ, which is 66-only.
        with self.assertRaises(x86_115.EvidenceError):
            x86_115.decode(window([0x0F, 0x73, 0xD8, 0x02]), 0)
        with self.assertRaises(x86_115.EvidenceError):
            x86_115.decode(window([0x0F, 0xD7, 0x08]), 0)


if __name__ == "__main__":
    unittest.main()
