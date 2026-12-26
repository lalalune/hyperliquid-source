"""SSE4.1 imm8 forms (66 0F 3A xx)."""
import pathlib
import struct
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
OPS = {"roundps": 0x08, "roundpd": 0x09, "roundss": 0x0A, "roundsd": 0x0B,
       "blendps": 0x0C, "blendpd": 0x0D, "pblendw": 0x0E, "palignr": 0x0F,
       "pextrb": 0x14, "pextrw3a": 0x15, "pextrd": 0x16, "extractps": 0x17,
       "pinsrb": 0x20, "insertps": 0x21, "pinsrd": 0x22, "dpps": 0x40,
       "dppd": 0x41}
A = 0x44332211_88776655_BBAA9988_FFEEDDCC
B = 0x01234567_89ABCDEF_0F1E2D3C_4B5A6978


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


def f32(value):
    return struct.unpack("<I", struct.pack("<f", value))[0]


def f64(value):
    return struct.unpack("<Q", struct.pack("<d", value))[0]


class Packed0F3ATests(unittest.TestCase):
    def run_op(self, tool, code, imm=0, dest=A, src=B, modrm=0xCA):
        machine = tool.Machine(None)
        machine.xmm[1] = dest
        machine.xmm[2] = src
        machine.regs[2] = 0x1122334455667788
        machine.cf = machine.zf = True
        row = tool.decode(window([0x66, 0x0F, 0x3A, code, modrm, imm]), 0)
        machine.step(row)
        self.assertTrue(machine.cf and machine.zf)
        return machine, row

    def test_decode_all(self):
        for tool in TOOLS:
            for op, code in OPS.items():
                with self.subTest(tool=tool.__name__, op=op):
                    _, row = self.run_op(tool, code, imm=0x5A)
                    want_b = ("r", 2) if op in ("pextrb", "pextrw3a", "pextrd",
                                                "extractps", "pinsrb",
                                                "pinsrd") else ("x", 2)
                    self.assertEqual((row.op, row.size, row.a, row.b, row.target),
                                     (op, 6, ("x", 1), want_b, 0x5A))

    def test_blend_and_palignr(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                m, _ = self.run_op(tool, 0x0C, imm=0b1010)
                self.assertEqual(m.xmm[1], (B & 0xFFFFFFFF00000000FFFFFFFF00000000)
                                 | (A & 0x00000000FFFFFFFF00000000FFFFFFFF))
                m, _ = self.run_op(tool, 0x0D, imm=0b10)
                self.assertEqual(m.xmm[1], (B & ~0xFFFFFFFFFFFFFFFF)
                                 | (A & 0xFFFFFFFFFFFFFFFF))
                m, _ = self.run_op(tool, 0x0E, imm=0b10100101)
                want = A
                for i in range(8):
                    if 0b10100101 & (1 << i):
                        want = want & ~(0xFFFF << (16 * i)) | ((B >> (16 * i)) & 0xFFFF) << (16 * i)
                self.assertEqual(m.xmm[1], want)
                m, _ = self.run_op(tool, 0x0F, imm=4)
                self.assertEqual(m.xmm[1], ((A << 128 | B) >> 32) & ((1 << 128) - 1))
                m, _ = self.run_op(tool, 0x0F, imm=16)
                self.assertEqual(m.xmm[1], A)
                m, _ = self.run_op(tool, 0x0F, imm=32)
                self.assertEqual(m.xmm[1], 0)
                # Self-source palignr/blend are exact.
                m, _ = self.run_op(tool, 0x0F, imm=1, modrm=0xC9)
                self.assertEqual(m.xmm[1], ((A << 128 | A) >> 8) & ((1 << 128) - 1))

    def test_round(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                src = f32(2.5) | f32(-2.5) << 32 | f32(1.5) << 64 | f32(-0.4) << 96
                # Nearest-even: 2.5->2, -2.5->-2, 1.5->2, -0.4->-0.0.
                m, _ = self.run_op(tool, 0x08, imm=0, src=src)
                self.assertEqual(m.xmm[1], f32(2.0) | f32(-2.0) << 32
                                 | f32(2.0) << 64 | f32(-0.0) << 96)
                m, _ = self.run_op(tool, 0x08, imm=1, src=src)  # floor
                self.assertEqual(m.xmm[1] & 0xFFFFFFFFFFFFFFFF,
                                 f32(2.0) | f32(-3.0) << 32)
                m, _ = self.run_op(tool, 0x08, imm=2, src=src)  # ceil
                self.assertEqual(m.xmm[1] & 0xFFFFFFFFFFFFFFFF,
                                 f32(3.0) | f32(-2.0) << 32)
                m, _ = self.run_op(tool, 0x08, imm=3, src=src)  # trunc
                self.assertEqual(m.xmm[1] & 0xFFFFFFFFFFFFFFFF,
                                 f32(2.0) | f32(-2.0) << 32)
                srcd = f64(3.5) | f64(-3.5) << 64
                m, _ = self.run_op(tool, 0x09, imm=0, src=srcd)
                self.assertEqual(m.xmm[1], f64(4.0) | f64(-4.0) << 64)
                # Scalar forms preserve the rest of the destination.
                m, _ = self.run_op(tool, 0x0A, imm=0, src=f32(2.5))
                self.assertEqual(m.xmm[1], (A & ~0xFFFFFFFF) | f32(2.0))
                m, _ = self.run_op(tool, 0x0B, imm=1, src=f64(-1.5))
                self.assertEqual(m.xmm[1], (A & ~0xFFFFFFFFFFFFFFFF) | f64(-2.0))
                # Inf preserved, sNaN quieted.
                m, _ = self.run_op(tool, 0x08, imm=0,
                                   src=0x7F800000 | 0x7F800001 << 32)
                self.assertEqual(m.xmm[1] & 0xFFFFFFFFFFFFFFFF,
                                 0x7F800000 | 0x7FC00001 << 32)

    def test_extract_insert(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                m, _ = self.run_op(tool, 0x14, imm=3)  # pextrb lane 3
                self.assertEqual(m.regs[2], (A >> 24) & 0xFF)
                m, _ = self.run_op(tool, 0x15, imm=5)  # pextrw lane 5
                self.assertEqual(m.regs[2], (A >> 80) & 0xFFFF)
                m, _ = self.run_op(tool, 0x16, imm=2)  # pextrd lane 2
                self.assertEqual(m.regs[2], (A >> 64) & 0xFFFFFFFF)
                m, _ = self.run_op(tool, 0x17, imm=1)  # extractps lane 1
                self.assertEqual(m.regs[2], (A >> 32) & 0xFFFFFFFF)
                # pinsrb/d read the GPR source (regs[2] preset above).
                m, _ = self.run_op(tool, 0x20, imm=0)
                self.assertEqual(m.xmm[1], (A & ~0xFF) | 0x88)
                m, _ = self.run_op(tool, 0x22, imm=3)
                self.assertEqual(m.xmm[1], (A & ~(0xFFFFFFFF << 96)) | 0x55667788 << 96)
                # insertps: src lane 2 -> dest lane 1, zero lanes 0 and 3.
                m, _ = self.run_op(tool, 0x21, imm=(2 << 6) | (1 << 4) | 0b1001)
                want = (A & (0xFFFFFFFF << 64)) | (((B >> 64) & 0xFFFFFFFF) << 32)
                self.assertEqual(m.xmm[1], want & ((1 << 128) - 1))

    def test_dp_and_memory_and_rex(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                dest = f32(1.0) | f32(2.0) << 32 | f32(3.0) << 64 | f32(4.0) << 96
                src = f32(5.0) | f32(6.0) << 32 | f32(7.0) << 64 | f32(8.0) << 96
                # Select lanes 0,2 (1*5+3*7=26), broadcast to lanes 1,3.
                m, _ = self.run_op(tool, 0x40, imm=0b0101 << 4 | 0b1010,
                                   dest=dest, src=src)
                self.assertEqual(m.xmm[1], f32(26.0) << 32 | f32(26.0) << 96)
                destd = f64(1.5) | f64(2.0) << 64
                srcd = f64(4.0) | f64(0.5) << 64
                m, _ = self.run_op(tool, 0x41, imm=0b11 << 4 | 0b01,
                                   dest=destd, src=srcd)
                self.assertEqual(m.xmm[1], f64(7.0))
                # m128 blend source.
                machine = tool.Machine(None)
                machine.xmm[1] = A
                addr = machine.memory.stack_base
                machine.regs[0] = addr
                machine.memory.write(addr, 16, B)
                machine.step(tool.decode(
                    window([0x66, 0x0F, 0x3A, 0x0C, 0x08, 0x0F]), 0))
                self.assertEqual(machine.xmm[1], B)
                # REX.R/B blendps xmm9, xmm10.
                machine = tool.Machine(None)
                machine.xmm[9], machine.xmm[10] = A, B
                row = tool.decode(window([0x66, 0x45, 0x0F, 0x3A, 0x0C, 0xCA, 0x0F]), 0)
                machine.step(row)
                self.assertEqual((row.size, machine.xmm[9]), (7, B))

    def test_prefixes_rejected(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                for raw in ([0x0F, 0x3A, 0x0C, 0xCA, 0x0F],
                            [0xF2, 0x66, 0x0F, 0x3A, 0x0C, 0xCA, 0x0F],
                            [0xF3, 0x66, 0x0F, 0x3A, 0x0C, 0xCA, 0x0F],
                            [0x66, 0xF2, 0x0F, 0x3A, 0x0C, 0xCA, 0x0F],
                            [0x66, 0x0F, 0x3A, 0x42, 0xCA, 0x0F]):
                    with self.assertRaises(tool.EvidenceError):
                        tool.decode(window(raw), 0)


if __name__ == "__main__":
    unittest.main()
