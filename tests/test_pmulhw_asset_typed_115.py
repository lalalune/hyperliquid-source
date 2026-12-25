"""PMULHW 66 0F E5 in the asset-decimal-scale and typed-data #115 tools.

asset_decimal_scale_115 runs the node #115 scale bodies (0x3c4b280,
0x434f580, 0x434f660, 0x3c479c0, 0x3f10820) on the shared bole_rate115
evaluator, whose decoder had no PMULHW branch; action_wire_typed_data_115
runs the user-signed action struct builders (the FDE extents loading the
HyperliquidTransaction: pieces slice) in its own interpreter, which
rejected every 66h form except xchg.  Both failed closed on PMULHW.
These tests drive each tool's decode/step directly.
"""
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import bole_rate115 as cpu  # noqa: E402
import asset_decimal_scale_115 as asset_tool  # noqa: E402
import action_wire_typed_data_115 as typed_tool  # noqa: E402

VA = 0x100000


def packed(*values):
    return sum((v & 0xFFFF) << (16 * i) for i, v in enumerate(values))


def reader(code):
    blob = bytes(code) + bytes(16)
    return lambda va, n: blob[va - VA:va - VA + n]


class FakeMemory:
    def __init__(self, blob=b"", base=0):
        self.blob, self.base = blob, base

    def bytes_at(self, addr, count):
        return self.blob[addr - self.base:addr - self.base + count]


def asset_machine(xmm=None, regs=None, memory=None):
    m = object.__new__(asset_tool.Machine)
    m.xmm = list(xmm or [0] * 16)
    m.regs = list(regs or [0] * 16)
    m.memory = memory or FakeMemory()
    m.cf = m.zf = m.sf = m.of = m.pf = True
    return m


def typed_machine(code, xmm=None, regs=None, mem=None):
    m = object.__new__(typed_tool.Machine)
    m.visited = {}
    m.xmm = list(xmm or [0] * 16)
    m.regs = list(regs or [0] * 16)
    m.mem = dict(mem or {})
    blob = bytes(code) + bytes(16)
    m.fetch = lambda va, n: blob[va - VA:va - VA + n]
    m.cf = m.zf = m.sf = m.pf = 1
    return m


LEFT = packed(0, 1, -1, 32767, -32768, 1000, -1000, 12345)
RIGHT = packed(0, 32767, 32767, 32767, -32768, -1000, 1000, -12345)
# High 16 bits of each signed 16x16 product.
EXPECT = packed(0, 0, -1, 16383, 16384, -16, -16, -2326)


class PmulhwTest(unittest.TestCase):
    def test_asset_decode_register_and_rex(self):
        row = asset_tool.decode_with_pmulhw(reader(b"\x66\x0f\xe5\xca"), VA)
        self.assertEqual((row.op, row.a, row.b, row.size),
                         ("pmulhw", ("x", 1), ("x", 2), 4))
        row = asset_tool.decode_with_pmulhw(reader(b"\x66\x45\x0f\xe5\xca"), VA)
        self.assertEqual((row.a, row.b, row.size), (("x", 9), ("x", 10), 5))

    def test_asset_step_signed_high_product_flags_unchanged(self):
        m = asset_machine(xmm=[LEFT, RIGHT] + [0] * 14)
        row = cpu.Insn(VA, 4, "pmulhw", ("x", 0), ("x", 1), 16)
        self.assertEqual(m.step(row), VA + 4)
        self.assertEqual(m.xmm[0], EXPECT)
        self.assertTrue(m.cf and m.zf and m.sf and m.of and m.pf)

    def test_asset_memory_source_aligned_and_unaligned(self):
        row = asset_tool.decode_with_pmulhw(reader(b"\x66\x0f\xe5\x00"), VA)
        self.assertEqual(row.b[0], "m")
        blob = RIGHT.to_bytes(16, "little") + bytes(16)
        m = asset_machine(xmm=[LEFT] + [0] * 15, regs=[0x2000] + [0] * 15,
                          memory=FakeMemory(blob, 0x2000))
        self.assertEqual(m.step(row), VA + 4)
        self.assertEqual(m.xmm[0], EXPECT)
        m = asset_machine(xmm=[LEFT] + [0] * 15, regs=[0x2001] + [0] * 15,
                          memory=FakeMemory(blob, 0x2000))
        with self.assertRaises(cpu.Halt):
            m.step(row)

    def test_typed_step_register_form(self):
        m = typed_machine(b"\x66\x0f\xe5\xca", xmm=[0, LEFT, RIGHT] + [0] * 13)
        self.assertEqual(m.step(VA), VA + 4)
        self.assertEqual(m.xmm[1], EXPECT)
        self.assertEqual((m.cf, m.zf, m.sf, m.pf), (1, 1, 1, 1))

    def test_typed_step_rex_and_memory_source(self):
        mem = {0x2000 + i: b for i, b in enumerate(RIGHT.to_bytes(16, "little"))}
        # pmulhw xmm9, [rax]
        m = typed_machine(b"\x66\x44\x0f\xe5\x08",
                          xmm=[0] * 9 + [LEFT] + [0] * 6,
                          regs=[0x2000] + [0] * 15, mem=mem)
        self.assertEqual(m.step(VA), VA + 5)
        self.assertEqual(m.xmm[9], EXPECT)
        m.regs[0] = 0x2001
        with self.assertRaises(typed_tool.Unsupported):
            m.step(VA)

    def test_non_66_forms_fail_closed(self):
        with self.assertRaises(cpu.EvidenceError):
            asset_tool.decode_with_pmulhw(reader(b"\x0f\xe5\xca"), VA)
        m = typed_machine(b"\x0f\xe5\xca", xmm=[LEFT, RIGHT] + [0] * 14)
        with self.assertRaises(typed_tool.Unsupported):
            m.step(VA)


if __name__ == "__main__":
    unittest.main()
