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
    return sum(value << (32 * index)
               for index, value in enumerate(values))


class RdmsrTests(unittest.TestCase):
    def test_forms_decode_and_halt(self):
        cases = [
            ([0x0F, 0x30], "wrmsr"), ([0x0F, 0x32], "rdmsr"),
            ([0x0F, 0x34], "sysenter"), ([0x0F, 0x35], "sysexit"),
            ([0x0F, 0x01, 0xF8], "swapgs"),
            ([0x0F, 0x01, 0xF9], "rdtscp"),
            ([0x0F, 0x01, 0xFD], "rdpru"),
            ([0x0F, 0x01, 0xFE], "invlpgb"),
            ([0x0F, 0x01, 0xFF], "tlbsync"),
        ]
        for raw, name in cases:
            row = x86_115.decode(window(raw), 0)
            self.assertEqual(row.op, name)
            with self.assertRaises(x86_115.Halt):
                run(raw)


if __name__ == "__main__":
    unittest.main()
