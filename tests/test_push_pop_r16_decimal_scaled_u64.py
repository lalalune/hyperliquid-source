import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import decimal_scaled_u64  # noqa: E402

M = decimal_scaled_u64


class StubImage:
    def __init__(self, raw):
        self.data = bytes(raw) + bytes(16)

    def fetch(self, va):
        return M.decode(self.data, va, va)

    def read_only(self, va):
        return None


def machine(raw, rax=0, rsp=0x1000, mem=None):
    m = M.Machine(StubImage(raw))
    m.set_reg(M.RAX, rax)
    m.set_reg(M.RSP, rsp)
    if mem:
        m.mem.update(mem)
    m.step()
    return m


class PushPopWidthTests(unittest.TestCase):
    def test_push_r16_moves_rsp_by_two(self):
        m = machine([0x66, 0x50], rax=0x1122334455661234)
        self.assertEqual(m.regs[M.RSP], 0xFFE)
        self.assertEqual(m.mem.get(0xFFE), 0x34)
        self.assertEqual(m.mem.get(0xFFF), 0x12)
        self.assertNotIn(0xFF8, m.mem)

    def test_pop_r16_moves_rsp_by_two_and_preserves_upper(self):
        m = machine([0x66, 0x58], rax=0xAAAAAAAAAAAAAAAA, rsp=0xFFE,
                    mem={0xFFE: 0x34, 0xFFF: 0x12})
        self.assertEqual(m.regs[M.RSP], 0x1000)
        self.assertEqual(m.regs[M.RAX], 0xAAAAAAAAAAAA1234)

    def test_push_r64_unchanged(self):
        m = machine([0x50], rax=0x1122334455667788)
        self.assertEqual(m.regs[M.RSP], 0xFF8)
        self.assertEqual([m.mem[0xFF8 + i] for i in range(8)],
                         [0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11])

    def test_pop_r64_unchanged(self):
        mem = {0xFF8 + i: b for i, b in enumerate(
            [0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11])}
        m = machine([0x58], rsp=0xFF8, mem=mem)
        self.assertEqual(m.regs[M.RSP], 0x1000)
        self.assertEqual(m.regs[M.RAX], 0x1122334455667788)

    def test_rex_w_wins_over_66(self):
        m = machine([0x66, 0x48, 0x50], rax=0x1122334455667788)
        self.assertEqual(m.regs[M.RSP], 0xFF8)


if __name__ == "__main__":
    unittest.main()
