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


class SgxvmxTests(unittest.TestCase):
    def test_forms_decode_and_halt(self):
        cases = [
            ([0x0F, 0x01, 0xC0], "enclv"), ([0x0F, 0x01, 0xC1], "vmcall"),
            ([0x0F, 0x01, 0xC2], "vmlaunch"),
            ([0x0F, 0x01, 0xC3], "vmresume"),
            ([0x0F, 0x01, 0xC4], "vmxoff"),
            ([0x0F, 0x01, 0xC5], "pconfig"),
            ([0x0F, 0x01, 0xCF], "encls"), ([0x0F, 0x01, 0xD4], "vmfunc"),
            ([0x0F, 0x01, 0xD7], "enclu"), ([0x0F, 0x37], "getsec"),
            ([0x0F, 0x78, 0xC1], "vmread"),
            ([0x0F, 0x79, 0xC1], "vmwrite"),
        ]
        for raw, name in cases:
            row = x86_115.decode(window(raw), 0)
            self.assertEqual(row.op, name)
            with self.assertRaises(x86_115.Halt):
                run(raw)


if __name__ == "__main__":
    unittest.main()
