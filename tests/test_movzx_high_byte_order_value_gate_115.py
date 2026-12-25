import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import order_value_gate_115 as M  # noqa: E402


class StubImage:
    def __init__(self, raw):
        self.data = bytes(raw) + bytes(16)

    def fetch(self, va):
        return M.decode(self.data, va, va)


def run(raw, regs):
    machine = M.Machine(StubImage(raw), 0, 0)
    for index, value in regs.items():
        machine.regs[index] = M.const(value)
    machine.step()
    return machine


class MovzxHighByteTests(unittest.TestCase):
    def test_movzx_eax_ah_reads_high_byte(self):
        # 0F B6 C4 = movzx eax, ah (no REX): ah is bits 15:8 of rax,
        # not spl (the low byte of rsp).
        m = run([0x0F, 0xB6, 0xC4],
                {0: 0x112233445566AB34, 4: 0x00007FFFFFFFCD00})
        self.assertEqual(m.regs[0].v, 0xAB)

    def test_movzx_ax_bh_preserves_upper_bits(self):
        # 66 0F B6 C7 = movzx ax, bh.
        m = run([0x66, 0x0F, 0xB6, 0xC7],
                {0: 0xAAAAAAAAAAAAAAAA, 3: 0x1122334455665A34, 7: 0x00007FFFFFFF00CD})
        self.assertEqual(m.regs[0].v, 0xAAAAAAAAAAAA005A)

    def test_rex_form_reads_spl(self):
        # 40 0F B6 C4 = movzx eax, spl: any REX byte selects the low
        # byte registers instead of the high bytes.
        m = run([0x40, 0x0F, 0xB6, 0xC4],
                {0: 0x112233445566AB34, 4: 0x00007FFFFFFF00CD})
        self.assertEqual(m.regs[0].v, 0xCD)

    def test_movzx_r8_unchanged(self):
        # 0F B6 C1 = movzx eax, cl.
        m = run([0x0F, 0xB6, 0xC1], {1: 0x1122334455667788})
        self.assertEqual(m.regs[0].v, 0x88)

    def test_movzx_r16_unchanged(self):
        # 0F B7 C1 = movzx eax, cx.
        m = run([0x0F, 0xB7, 0xC1], {1: 0x1122334455667788})
        self.assertEqual(m.regs[0].v, 0x7788)


if __name__ == "__main__":
    unittest.main()
