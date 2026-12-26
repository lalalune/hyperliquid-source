"""Packed multiply / psadbw forms in vault-withdraw-gate (66 0F E4/E5/F4/F5/F6)."""
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import vault_withdraw_gate_115 as tool  # noqa: E402

OPS = {"pmulhuw": 0xE4, "pmulhw": 0xE5, "pmuludq": 0xF4,
       "pmaddwd": 0xF5, "psadbw": 0xF6}
A = 0x7FFF80007FFF0001_FFFFFFFF80000001
B = 0x80007FFF00007FFF_0000000180000000


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


def lanes(value, bits, signed=False):
    out = []
    for at in range(0, 128, bits):
        lane = (value >> at) & ((1 << bits) - 1)
        if signed and lane >> (bits - 1):
            lane -= 1 << bits
        out.append(lane)
    return out


def expected(op, a, b):
    if op in ("pmulhuw", "pmulhw"):
        signed = op == "pmulhw"
        return sum((((x * y) >> 16) & 0xFFFF) << (16 * i) for i, (x, y)
                   in enumerate(zip(lanes(a, 16, signed), lanes(b, 16, signed))))
    if op == "pmuludq":
        return (lanes(a, 32)[0] * lanes(b, 32)[0]
                | lanes(a, 32)[2] * lanes(b, 32)[2] << 64)
    if op == "pmaddwd":
        x, y = lanes(a, 16, True), lanes(b, 16, True)
        return sum(((x[i] * y[i] + x[i + 1] * y[i + 1]) & 0xFFFFFFFF) << (16 * i)
                   for i in range(0, 8, 2))
    x, y = lanes(a, 8), lanes(b, 8)
    return (sum(abs(x[i] - y[i]) for i in range(8))
            | sum(abs(x[i] - y[i]) for i in range(8, 16)) << 64)


class VaultPackTests(unittest.TestCase):
    def run_op(self, code, dest=A, src=B, modrm=0xCA):
        machine = tool.Machine(None)
        machine.xmm[1] = dest
        machine.xmm[2] = src
        machine.cf = machine.zf = True
        row = tool.decode(window([0x66, 0x0F, code, modrm]), 0)
        machine.step(row)
        self.assertTrue(machine.cf and machine.zf)
        return machine, row

    def test_decode_and_values(self):
        for op, code in OPS.items():
            with self.subTest(op=op):
                m, row = self.run_op(code)
                self.assertEqual((row.op, row.size, row.a, row.b),
                                 (op, 4, ("x", 1), ("x", 2)))
                self.assertEqual(m.xmm[1], expected(op, A, B))
                m, _ = self.run_op(code, modrm=0xC9)
                self.assertEqual(m.xmm[1], expected(op, A, A))

    def test_edges_memory_rex_prefixes(self):
        # pmulhw(-32768,-32768) high word is 0x4000; psadbw max 8*255.
        m, _ = self.run_op(0xE5, dest=0x8000, src=0x8000)
        self.assertEqual(m.xmm[1] & 0xFFFF, 0x4000)
        m, _ = self.run_op(0xF6, dest=(1 << 128) - 1, src=0)
        self.assertEqual(m.xmm[1], 2040 | 2040 << 64)
        machine = tool.Machine(None)
        machine.xmm[1] = A
        addr = machine.memory.stack_base
        machine.regs[0] = addr
        machine.memory.write(addr, 16, B)
        machine.step(tool.decode(window([0x66, 0x0F, 0xF5, 0x08]), 0))
        self.assertEqual(machine.xmm[1], expected("pmaddwd", A, B))
        machine = tool.Machine(None)
        machine.xmm[9], machine.xmm[10] = A, B
        row = tool.decode(window([0x66, 0x45, 0x0F, 0xE4, 0xCA]), 0)
        machine.step(row)
        self.assertEqual((row.size, machine.xmm[9]), (5, expected("pmulhuw", A, B)))
        for raw in ([0x0F, 0xE4, 0xCA], [0xF2, 0x66, 0x0F, 0xE4, 0xCA],
                    [0x66, 0xF3, 0x0F, 0xE4, 0xCA]):
            with self.assertRaises(tool.EvidenceError):
                tool.decode(window(raw), 0)


if __name__ == "__main__":
    unittest.main()
