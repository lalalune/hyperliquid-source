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


class Prefetch3dTests(unittest.TestCase):
    def test_hints_do_not_dereference(self):
        # 0f 0d 00: prefetch [rax]; 0f 0d 10: prefetchwt1 [rax].
        # An unmapped address faults nothing for a hint.
        for raw, name in (([0x0F, 0x0D, 0x00], "prefetch"),
                          ([0x0F, 0x0D, 0x10], "prefetchwt1")):
            row = x86_115.decode(window(raw), 0)
            self.assertEqual(row.op, name)
            run(raw, regs={0: 0x1234})

    def test_register_operand_rejected(self):
        with self.assertRaises(x86_115.EvidenceError):
            x86_115.decode(window([0x0F, 0x0D, 0xC0]), 0)


if __name__ == "__main__":
    unittest.main()
