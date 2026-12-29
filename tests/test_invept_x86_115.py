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


class InveptTests(unittest.TestCase):
    def step(self, raw, kind):
        m = x86_115.Machine(None)
        m.regs[0] = kind
        m.regs[1] = x86_115.HEAP_BASE
        # 66 0f 38 80 01: invept rax, [rcx]; 81: invvpid
        m.step(x86_115.decode(window(raw), 0))
        return m

    def test_valid_types_clear_cf_zf(self):
        for kind in (0, 1, 2):
            m = self.step([0x66, 0x0F, 0x38, 0x80, 0x01], kind)
            self.assertEqual((m.cf, m.zf), (False, False))
        m = self.step([0x66, 0x0F, 0x38, 0x81, 0x01], 3)
        self.assertEqual((m.cf, m.zf), (False, False))

    def test_invalid_type_sets_zf(self):
        m = self.step([0x66, 0x0F, 0x38, 0x80, 0x01], 3)
        self.assertEqual((m.cf, m.zf), (False, True))
        m = self.step([0x66, 0x0F, 0x38, 0x81, 0x01], 4)
        self.assertEqual((m.cf, m.zf), (False, True))

    def test_register_operand_rejected(self):
        with self.assertRaises(x86_115.EvidenceError):
            x86_115.decode(window([0x66, 0x0F, 0x38, 0x80, 0xC1]), 0)


if __name__ == "__main__":
    unittest.main()
