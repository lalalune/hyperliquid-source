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
    # values are dwords low-to-high
    return sum(value << (32 * index)
               for index, value in enumerate(values))


class CetTests(unittest.TestCase):
    def test_endbr32(self):
        # f3 0f 1e fb: endbr32 decodes as a 4-byte landing pad.
        row = x86_115.decode(window([0xF3, 0x0F, 0x1E, 0xFB]), 0)
        self.assertEqual((row.op, row.size), ("endbr32", 4))
        run([0xF3, 0x0F, 0x1E, 0xFB])

    def test_rdssp_reads_zero(self):
        # f3 48 0f 1e e9: rdsspq rcx; f3 0f 1e e9: rdsspd rcx.
        # With CET-SS disabled the shadow-stack pointer reads 0
        # (the hint-nop decode used to leave the register alone).
        got = run([0xF3, 0x48, 0x0F, 0x1E, 0xE9], regs={1: 0xDEAD})
        self.assertEqual(got.regs[1], 0)
        got = run([0xF3, 0x0F, 0x1E, 0xE9],
                  regs={1: 0x100000000 | 0xDEAD})
        self.assertEqual(got.regs[1], 0)

    def test_incssp_is_nop(self):
        # f3 48 0f ae e9: incsspq rcx changes nothing here.
        got = run([0xF3, 0x48, 0x0F, 0xAE, 0xE9], regs={1: 3})
        self.assertEqual(got.regs[1], 3)


if __name__ == "__main__":
    unittest.main()
