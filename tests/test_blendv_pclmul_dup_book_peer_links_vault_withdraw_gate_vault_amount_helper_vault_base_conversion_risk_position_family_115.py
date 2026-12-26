"""BLENDV/PCLMULQDQ/LDDQU/MOVDDUP/MOVSLDUP/MOVSHDUP forms."""
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import book_peer_links_115  # noqa: E402
import vault_withdraw_gate_115  # noqa: E402
import vault_amount_helper115  # noqa: E402
import vault_base_conversion115  # noqa: E402
import risk_position_family115  # noqa: E402
TOOLS = (book_peer_links_115, vault_withdraw_gate_115, vault_amount_helper115, vault_base_conversion115, risk_position_family115,)
A = 0x44332211_88776655_BBAA9988_FFEEDDCC
B = 0x01234567_89ABCDEF_0F1E2D3C_4B5A6978


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


def clmul(one, two):
    result = 0
    while two:
        if two & 1:
            result ^= one
        one <<= 1
        two >>= 1
    return result & ((1 << 128) - 1)


class BlendvDupTests(unittest.TestCase):
    def run_raw(self, tool, raw, dest=A, src=B, mask=0):
        machine = tool.Machine(None)
        machine.xmm[0] = mask
        machine.xmm[1] = dest
        machine.xmm[2] = src
        machine.cf = machine.zf = True
        row = tool.decode(window(raw), 0)
        machine.step(row)
        self.assertTrue(machine.cf and machine.zf)
        return machine, row

    def test_blendv(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                # Byte mask: sign bits on even bytes only.
                mask = sum(0x80 << (16 * i) for i in range(8))
                m, row = self.run_raw(tool, [0x66, 0x0F, 0x38, 0x10, 0xCA], mask=mask)
                self.assertEqual((row.op, row.size), ("pblendvb", 5))
                want = A
                for i in range(0, 16, 2):
                    want = want & ~(0xFF << (8 * i)) | ((B >> (8 * i)) & 0xFF) << (8 * i)
                self.assertEqual(m.xmm[1], want)
                m, _ = self.run_raw(tool, [0x66, 0x0F, 0x38, 0x14, 0xCA],
                                    mask=0x80000000 << 32 | 0x80000000 << 96)
                self.assertEqual(m.xmm[1], (A & 0x00000000FFFFFFFF00000000FFFFFFFF)
                                 | (B & 0xFFFFFFFF00000000FFFFFFFF00000000))
                m, _ = self.run_raw(tool, [0x66, 0x0F, 0x38, 0x15, 0xCA],
                                    mask=1 << 127)
                self.assertEqual(m.xmm[1], (B & ~0xFFFFFFFFFFFFFFFF)
                                 | (A & 0xFFFFFFFFFFFFFFFF))
                # Zero mask keeps destination; all-ones mask takes source.
                m, _ = self.run_raw(tool, [0x66, 0x0F, 0x38, 0x10, 0xCA], mask=0)
                self.assertEqual(m.xmm[1], A)
                m, _ = self.run_raw(tool, [0x66, 0x0F, 0x38, 0x10, 0xCA],
                                    mask=(1 << 128) - 1)
                self.assertEqual(m.xmm[1], B)

    def test_pclmulqdq(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                for imm in (0x00, 0x01, 0x10, 0x11):
                    m, row = self.run_raw(tool, [0x66, 0x0F, 0x3A, 0x44, 0xCA, imm])
                    one = (A >> (64 if imm & 1 else 0)) & 0xFFFFFFFFFFFFFFFF
                    two = (B >> (64 if imm & 0x10 else 0)) & 0xFFFFFFFFFFFFFFFF
                    self.assertEqual((row.op, m.xmm[1]), ("pclmulqdq", clmul(one, two)))
                # x^63 * x^63 = x^126; identity and zero.
                m, _ = self.run_raw(tool, [0x66, 0x0F, 0x3A, 0x44, 0xCA, 0],
                                    dest=1 << 63, src=1 << 63)
                self.assertEqual(m.xmm[1], 1 << 126)
                m, _ = self.run_raw(tool, [0x66, 0x0F, 0x3A, 0x44, 0xCA, 0],
                                    dest=A, src=1)
                self.assertEqual(m.xmm[1], A & 0xFFFFFFFFFFFFFFFF)

    def test_dup_and_lddqu(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                m, row = self.run_raw(tool, [0xF2, 0x0F, 0x12, 0xCA])
                self.assertEqual((row.op, m.xmm[1]),
                                 ("movddup", (B & 0xFFFFFFFFFFFFFFFF)
                                  | (B & 0xFFFFFFFFFFFFFFFF) << 64))
                m, _ = self.run_raw(tool, [0xF3, 0x0F, 0x12, 0xCA])
                self.assertEqual(m.xmm[1], (B & 0xFFFFFFFF) | (B & 0xFFFFFFFF) << 32
                                 | ((B >> 64) & 0xFFFFFFFF) << 64
                                 | ((B >> 64) & 0xFFFFFFFF) << 96)
                m, _ = self.run_raw(tool, [0xF3, 0x0F, 0x16, 0xCA])
                self.assertEqual(m.xmm[1], ((B >> 32) & 0xFFFFFFFF)
                                 | ((B >> 32) & 0xFFFFFFFF) << 32
                                 | ((B >> 96) & 0xFFFFFFFF) << 64
                                 | ((B >> 96) & 0xFFFFFFFF) << 96)
                # LDDQU loads m128; register operand is invalid.
                machine = tool.Machine(None)
                addr = machine.memory.stack_base
                machine.regs[0] = addr
                machine.memory.write(addr, 16, B)
                row = tool.decode(window([0xF2, 0x0F, 0xF0, 0x08]), 0)
                machine.step(row)
                self.assertEqual((row.op, machine.xmm[1]), ("lddqu", B))
                with self.assertRaises(tool.EvidenceError):
                    tool.decode(window([0xF2, 0x0F, 0xF0, 0xCA]), 0)
                # REX.R/B blendvps xmm9, xmm10 with xmm0 mask.
                machine = tool.Machine(None)
                machine.xmm[0] = (1 << 128) - 1
                machine.xmm[9], machine.xmm[10] = A, B
                row = tool.decode(window([0x66, 0x45, 0x0F, 0x38, 0x14, 0xCA]), 0)
                machine.step(row)
                self.assertEqual((row.size, machine.xmm[9]), (6, B))

    def test_prefixes_rejected(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                for raw in ([0x0F, 0x38, 0x14, 0xCA],
                            [0xF2, 0x66, 0x0F, 0x38, 0x14, 0xCA],
                            [0x66, 0xF2, 0x0F, 0x38, 0x14, 0xCA],
                            [0x66, 0x0F, 0xF0, 0x08],
                            [0xF3, 0x0F, 0xF0, 0x08],
                            [0x66, 0x0F, 0x12, 0xCA],
                            [0xF2, 0x0F, 0x16, 0xCA]):
                    with self.assertRaises(tool.EvidenceError):
                        tool.decode(window(raw), 0)


if __name__ == "__main__":
    unittest.main()
