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


class SegdescTests(unittest.TestCase):
    def test_group_forms_decode_and_halt(self):
        cases = [
            ([0x0F, 0x00, 0x00], "sldt"), ([0x0F, 0x00, 0x08], "str"),
            ([0x0F, 0x00, 0x10], "lldt"), ([0x0F, 0x00, 0x18], "ltr"),
            ([0x0F, 0x00, 0x20], "verr"), ([0x0F, 0x00, 0x28], "verw"),
            ([0x0F, 0x01, 0x00], "sgdt"), ([0x0F, 0x01, 0x08], "sidt"),
            ([0x0F, 0x01, 0x10], "lgdt"), ([0x0F, 0x01, 0x18], "lidt"),
            ([0x0F, 0x01, 0x20], "smsw"), ([0x0F, 0x01, 0x30], "lmsw"),
            ([0x0F, 0x02, 0xC1], "lar"), ([0x0F, 0x03, 0xC1], "lsl"),
        ]
        for raw, name in cases:
            row = x86_115.decode(window(raw), 0)
            self.assertEqual((row.op, row.size), (name, 3))
            with self.assertRaises(x86_115.Halt):
                run(raw)


if __name__ == "__main__":
    unittest.main()
