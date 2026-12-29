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


class Len15Tests(unittest.TestCase):
    def test_fifteen_bytes_ok(self):
        row = x86_115.decode(window([0x66] * 14 + [0x90]), 0)
        self.assertEqual(row.size, 15)

    def test_sixteen_bytes_rejected(self):
        with self.assertRaises(x86_115.EvidenceError):
            x86_115.decode(window([0x66] * 15 + [0x90]), 0)

    def test_prefix_flood_rejected_not_crash(self):
        with self.assertRaises(x86_115.EvidenceError):
            x86_115.decode(window([0x66] * 20 + [0x90]), 0)

    def test_long_immediate_rejected_not_crash(self):
        raw = [0x66] * 10 + [0x48, 0xB8] + [0] * 8
        with self.assertRaises(x86_115.EvidenceError):
            x86_115.decode(window(raw), 0)

    def test_normal_instruction_unchanged(self):
        row = x86_115.decode(window([0x48, 0x89, 0xD8]), 0)
        self.assertEqual((row.op, row.size), ("mov", 3))


if __name__ == "__main__":
    unittest.main()
