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


class PkruTests(unittest.TestCase):
    def test_wrpkru_then_rdpkru(self):
        # 0f 01 ef: wrpkru; 0f 01 ee: rdpkru (ECX selector zero)
        machine = run([0x0F, 0x01, 0xEF],
                      regs={x86_115.RAX: 0x55555555, x86_115.RCX: 0,
                            x86_115.RDX: 0})
        machine.regs[x86_115.RAX] = 0
        machine.regs[x86_115.RDX] = 0xFFFFFFFF
        machine.step(x86_115.decode(window([0x0F, 0x01, 0xEE]), 0))
        self.assertEqual(machine.regs[x86_115.RAX], 0x55555555)
        self.assertEqual(machine.regs[x86_115.RDX], 0)

    def test_nonzero_selector_refused(self):
        with self.assertRaises(x86_115.Halt):
            run([0x0F, 0x01, 0xEE], regs={x86_115.RCX: 1})


if __name__ == "__main__":
    unittest.main()
