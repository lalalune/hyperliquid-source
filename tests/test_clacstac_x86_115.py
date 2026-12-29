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


class ClacStacTests(unittest.TestCase):
    def test_stac_clac_and_pushf_bit18(self):
        # 0f 01 cb: stac; 0f 01 ca: clac; 9c: pushf
        machine = run([0x0F, 0x01, 0xCB],
                       regs={x86_115.RSP: x86_115.STACK_TOP - 0x100})
        machine.step(x86_115.decode(window([0x9C]), 0))
        pushed = machine.memory.read(machine.regs[x86_115.RSP], 8)
        self.assertTrue(pushed & 0x40000)
        machine.step(x86_115.decode(window([0x0F, 0x01, 0xCA]), 0))
        machine.step(x86_115.decode(window([0x9C]), 0))
        pushed = machine.memory.read(machine.regs[x86_115.RSP], 8)
        self.assertFalse(pushed & 0x40000)

    def test_popf_loads_ac(self):
        # 9d: popf with AC set in the stacked image, then pushf
        machine = x86_115.Machine(None)
        machine.regs[x86_115.RSP] = x86_115.STACK_TOP - 0x100
        machine.memory.write(machine.regs[x86_115.RSP], 8, 0x40002)
        machine.step(x86_115.decode(window([0x9D]), 0))
        machine.step(x86_115.decode(window([0x9C]), 0))
        pushed = machine.memory.read(machine.regs[x86_115.RSP], 8)
        self.assertTrue(pushed & 0x40000)


if __name__ == "__main__":
    unittest.main()
