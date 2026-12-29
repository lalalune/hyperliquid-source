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


class WaitpkgTests(unittest.TestCase):
    def test_tpause_umwait_umonitor_decode_and_step(self):
        # 66 0f ae f3: tpause ebx; f2 0f ae f3: umwait ebx;
        # f3 0f ae 33: umonitor [rbx]
        for raw, name in (([0x66, 0x0F, 0xAE, 0xF3], "tpause"),
                          ([0xF2, 0x0F, 0xAE, 0xF3], "umwait"),
                          ([0xF3, 0x0F, 0xAE, 0x33], "umonitor")):
            self.assertEqual(x86_115.decode(window(raw), 0).op, name)
            machine = run(raw, regs={x86_115.RBX: x86_115.HEAP_BASE})
            self.assertEqual(machine.regs[x86_115.RBX],
                             x86_115.HEAP_BASE)
            if name != "umonitor":
                self.assertFalse(machine.cf)

    def test_wrong_operand_forms_rejected(self):
        # tpause/umwait are register-only, umonitor memory-only,
        # and the 66 memory form is CLWB, not TPAUSE.
        for raw in ([0x66, 0x0F, 0xAE, 0x33], [0xF2, 0x0F, 0xAE, 0x33],
                    [0xF3, 0x0F, 0xAE, 0xF3]):
            with self.assertRaises(x86_115.EvidenceError):
                x86_115.decode(window(raw), 0)


if __name__ == "__main__":
    unittest.main()
