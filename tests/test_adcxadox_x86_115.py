import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115  # noqa: E402


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


def run(raw, xmm0=0, xmm1=0, regs=None):
    machine = x86_115.Machine(None)
    machine.xmm[0] = xmm0
    machine.xmm[1] = xmm1
    for reg, value in (regs or {}).items():
        machine.regs[reg] = value
    machine.step(x86_115.decode(window(raw), 0))
    return machine



class AdcxAdoxTests(unittest.TestCase):
    def test_adcx_uses_cf_and_preserves_of(self):
        # 66 0f 38 f6 c3: adcx eax, ebx
        machine = x86_115.Machine(None)
        machine.regs[0] = 0xFFFFFFFF
        machine.regs[3] = 1
        machine.cf = True
        machine.of = True
        machine.step(x86_115.decode(window([0x66, 0x0F, 0x38, 0xF6, 0xC3]), 0))
        self.assertEqual(machine.regs[0], 1)
        self.assertTrue(machine.cf)
        self.assertTrue(machine.of)

    def test_adox_uses_of_and_preserves_cf(self):
        # f3 48 0f 38 f6 c3: adox rax, rbx
        machine = x86_115.Machine(None)
        machine.regs[0] = (1 << 64) - 2
        machine.regs[3] = 1
        machine.of = True
        machine.cf = False
        machine.step(x86_115.decode(
            window([0xF3, 0x48, 0x0F, 0x38, 0xF6, 0xC3]), 0))
        self.assertEqual(machine.regs[0], 0)
        self.assertTrue(machine.of)
        self.assertFalse(machine.cf)

    def test_plain_and_f2_forms_rejected(self):
        for raw in ([0x0F, 0x38, 0xF6, 0xC3], [0xF2, 0x0F, 0x38, 0xF6, 0xC3]):
            with self.assertRaises(x86_115.EvidenceError):
                x86_115.decode(window(raw), 0)


if __name__ == "__main__":
    unittest.main()
