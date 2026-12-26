"""SSE4.1 widening moves, MOVNTDQA, PCMPGTQ (66 0F 38 xx)."""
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
OPS = {"pmovsxbw": 0x20, "pmovsxbd": 0x21, "pmovsxbq": 0x22,
       "pmovsxwd": 0x23, "pmovsxwq": 0x24, "pmovsxdq": 0x25,
       "movntdqa": 0x2A, "pmovzxbw": 0x30, "pmovzxbd": 0x31,
       "pmovzxbq": 0x32, "pmovzxwd": 0x33, "pmovzxwq": 0x34,
       "pmovzxdq": 0x35, "pcmpgtq": 0x37}
A = 0x8000000000000001_FFFFFFFFFFFFFFFF
B = 0x7FFF8000FF7F8001_80FF7FFF0001FFFF


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


def expected(op, a, b):
    if op == "movntdqa":
        return b
    if op == "pcmpgtq":
        out = 0
        for at in (0, 64):
            lv, rv = (a >> at) & ((1 << 64) - 1), (b >> at) & ((1 << 64) - 1)
            if lv >> 63:
                lv -= 1 << 64
            if rv >> 63:
                rv -= 1 << 64
            if lv > rv:
                out |= ((1 << 64) - 1) << at
        return out
    src_bits = {"b": 8, "w": 16, "d": 32}[op[6]]
    dst_bits = {"w": 16, "d": 32, "q": 64}[op[7]]
    out = 0
    for i in range(128 // dst_bits):
        lane = (b >> (src_bits * i)) & ((1 << src_bits) - 1)
        if op[4] == "s" and lane >> (src_bits - 1):
            lane -= 1 << src_bits
        out |= (lane & ((1 << dst_bits) - 1)) << (dst_bits * i)
    return out


class Widening0F38Tests(unittest.TestCase):
    def run_op(self, tool, raw, dest=A, src=B):
        machine = tool.Machine(None)
        machine.xmm[1] = dest
        machine.xmm[2] = src
        machine.cf = machine.zf = True
        row = tool.decode(window(raw), 0)
        machine.step(row)
        self.assertTrue(machine.cf and machine.zf)
        return machine, row

    def test_decode_and_values(self):
        for tool in TOOLS:
            for op, code in OPS.items():
                if op == "movntdqa":
                    continue
                with self.subTest(tool=tool.__name__, op=op):
                    machine, row = self.run_op(
                        tool, [0x66, 0x0F, 0x38, code, 0xCA])
                    self.assertEqual((row.op, row.size, row.a, row.b),
                                     (op, 5, ("x", 1), ("x", 2)))
                    self.assertEqual(machine.xmm[1], expected(op, A, B))

    def test_edges(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                # Sign vs zero extension of 0x80 byte / 0x8000 word.
                m, _ = self.run_op(tool, [0x66, 0x0F, 0x38, 0x20, 0xCA],
                                   src=0x80)
                self.assertEqual(m.xmm[1] & 0xFFFF, 0xFF80)
                m, _ = self.run_op(tool, [0x66, 0x0F, 0x38, 0x30, 0xCA],
                                   src=0x80)
                self.assertEqual(m.xmm[1] & 0xFFFF, 0x0080)
                m, _ = self.run_op(tool, [0x66, 0x0F, 0x38, 0x24, 0xCA],
                                   src=0x8000)
                self.assertEqual(m.xmm[1], 0xFFFFFFFFFFFF8000)
                # PCMPGTQ signed: -1 is not > 1; 1 > -1 in high lane.
                m, _ = self.run_op(tool, [0x66, 0x0F, 0x38, 0x37, 0xCA],
                                   dest=1 << 64 | ((1 << 64) - 1), src=A)
                self.assertEqual(m.xmm[1], ((1 << 64) - 1) << 64)

    def test_memory_source(self):
        for tool in TOOLS:
            for op, code in OPS.items():
                with self.subTest(tool=tool.__name__, op=op):
                    machine = tool.Machine(None)
                    machine.xmm[1] = A
                    addr = machine.memory.stack_base
                    machine.regs[0] = addr
                    machine.memory.write(addr, 16, B)
                    machine.step(tool.decode(
                        window([0x66, 0x0F, 0x38, code, 0x08]), 0))
                    self.assertEqual(machine.xmm[1], expected(op, A, B))

    def test_rex_and_prefixes(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                machine = tool.Machine(None)
                machine.xmm[9], machine.xmm[10] = A, B
                row = tool.decode(window([0x66, 0x45, 0x0F, 0x38, 0x20, 0xCA]), 0)
                machine.step(row)
                self.assertEqual((row.size, machine.xmm[9]),
                                 (6, expected("pmovsxbw", A, B)))
                for raw in ([0x0F, 0x38, 0x20, 0xCA],
                            [0xF2, 0x66, 0x0F, 0x38, 0x20, 0xCA],
                            [0xF3, 0x66, 0x0F, 0x38, 0x20, 0xCA],
                            [0x66, 0xF2, 0x0F, 0x38, 0x20, 0xCA],
                            [0x66, 0x0F, 0x38, 0x2A, 0xCA],
                            [0x66, 0x0F, 0x38, 0x17, 0xCA]):
                    with self.assertRaises(tool.EvidenceError):
                        tool.decode(window(raw), 0)


if __name__ == "__main__":
    unittest.main()
