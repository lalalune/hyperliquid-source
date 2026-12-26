"""SSSE3/SSE4.1 packed forms (66 0F 38 xx)."""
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
OPS = {"pshufb": 0x00, "phaddw": 0x01, "phaddd": 0x02, "phaddsw": 0x03,
       "pmaddubsw": 0x04, "phsubw": 0x05, "phsubd": 0x06, "phsubsw": 0x07,
       "psignb": 0x08, "psignw": 0x09, "psignd": 0x0A, "pmulhrsw": 0x0B,
       "pabsb": 0x1C, "pabsw": 0x1D, "pabsd": 0x1E, "pmuldq": 0x28,
       "pcmpeqq": 0x29, "packusdw": 0x2B, "pminsb": 0x38, "pminsd": 0x39,
       "pminud": 0x3B, "pmaxsb": 0x3C, "pmaxsd": 0x3D, "pmaxud": 0x3F,
       "pmulld": 0x40, "phminposuw": 0x41}
# Word lanes include -32768, 32767, 0, -1; byte lanes include 0x80/0xFF.
A = 0x7FFF80007FFF0001_FFFFFFFF80000001
B = 0x80007FFF00007FFF_0000000180000000
C = 0x0F8E0D0C8B0A0908_0706050403020100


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


def pack(values, bits):
    return sum((v & ((1 << bits) - 1)) << (bits * i)
               for i, v in enumerate(values))


def sat(value, bits=16):
    return min((1 << (bits - 1)) - 1, max(-(1 << (bits - 1)), value))


def expected(op, a, b):
    if op == "pshufb":
        src = lanes(a, 8)
        return pack([0 if c & 0x80 else src[c & 15] for c in lanes(b, 8)], 8)
    if op in ("phaddw", "phaddd", "phaddsw", "phsubw", "phsubd", "phsubsw"):
        bits = 32 if op.endswith("d") else 16
        out = []
        for vec in (a, b):
            src = lanes(vec, bits, True)
            for i in range(0, len(src), 2):
                v = src[i] + src[i + 1] if op[2] == "a" else src[i] - src[i + 1]
                out.append(sat(v) if op.endswith("sw") else v)
        return pack(out, bits)
    if op == "pmaddubsw":
        u, s = lanes(a, 8), lanes(b, 8, True)
        return pack([sat(u[i] * s[i] + u[i + 1] * s[i + 1])
                     for i in range(0, 16, 2)], 16)
    if op in ("psignb", "psignw", "psignd"):
        bits = {"b": 8, "w": 16, "d": 32}[op[-1]]
        return pack([0 if s == 0 else v if s > 0 else -v for v, s in
                     zip(lanes(a, bits, True), lanes(b, bits, True))], bits)
    if op == "pmulhrsw":
        return pack([(((x * y) >> 14) + 1) >> 1 for x, y in
                     zip(lanes(a, 16, True), lanes(b, 16, True))], 16)
    if op in ("pabsb", "pabsw", "pabsd"):
        bits = {"b": 8, "w": 16, "d": 32}[op[-1]]
        return pack([abs(v) for v in lanes(b, bits, True)], bits)
    if op == "pmuldq":
        return pack([lanes(a, 32, True)[i] * lanes(b, 32, True)[i]
                     for i in (0, 2)], 64)
    if op == "pmulld":
        return pack([x * y for x, y in zip(lanes(a, 32, True),
                                           lanes(b, 32, True))], 32)
    if op == "pcmpeqq":
        return pack([(1 << 64) - 1 if x == y else 0 for x, y in
                     zip(lanes(a, 64), lanes(b, 64))], 64)
    if op == "packusdw":
        return pack([min(0xFFFF, max(0, v)) for vec in (a, b)
                     for v in lanes(vec, 32, True)], 16)
    if op == "phminposuw":
        src = lanes(b, 16)
        return min(src) | src.index(min(src)) << 16
    bits = 8 if op.endswith("b") else 32
    signed = not op.endswith("ud")
    pick = min if op[1:4] == "min" else max
    return pack([pick(x, y) for x, y in zip(lanes(a, bits, signed),
                                            lanes(b, bits, signed))], bits)


class Packed0F38Tests(unittest.TestCase):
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
                for src in (B, C):
                    with self.subTest(tool=tool.__name__, op=op, src=hex(src)):
                        machine, row = self.run_op(
                            tool, [0x66, 0x0F, 0x38, code, 0xCA], src=src)
                        self.assertEqual((row.op, row.size, row.a, row.b),
                                         (op, 5, ("x", 1), ("x", 2)))
                        self.assertEqual(machine.xmm[1], expected(op, A, src))

    def test_edges(self):
        # Hardcoded: pmulhrsw(-32768,-32768) wraps to 0x8000,
        # pmulhrsw(32767,32767) rounds to 0x7FFE; phaddsw saturates;
        # pshufb high-bit control zeroes; phminposuw first tie wins.
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                m, _ = self.run_op(tool, [0x66, 0x0F, 0x38, 0x0B, 0xCA],
                                   dest=0x7FFF8000, src=0x7FFF8000)
                self.assertEqual(m.xmm[1] & 0xFFFFFFFF, 0x7FFE8000)
                m, _ = self.run_op(tool, [0x66, 0x0F, 0x38, 0x03, 0xCA],
                                   dest=0x7FFF7FFF, src=0x80008000)
                self.assertEqual(m.xmm[1], 0x8000 << 64 | 0x7FFF)
                m, _ = self.run_op(tool, [0x66, 0x0F, 0x38, 0x00, 0xCA],
                                   dest=0x1122334455667788,
                                   src=0x800F0100)
                self.assertEqual(m.xmm[1] & 0xFFFFFFFF, 0x00007788)
                m, _ = self.run_op(tool, [0x66, 0x0F, 0x38, 0x41, 0xCA],
                                   src=0xFFFFFFFFFFFFFFFF0005000300030009)
                self.assertEqual(m.xmm[1], 0x00010003)
                # Signed vs unsigned dword min on 0x80000000 vs 1.
                m, _ = self.run_op(tool, [0x66, 0x0F, 0x38, 0x39, 0xCA],
                                   dest=0x80000000, src=1)
                self.assertEqual(m.xmm[1] & 0xFFFFFFFF, 0x80000000)
                m, _ = self.run_op(tool, [0x66, 0x0F, 0x38, 0x3B, 0xCA],
                                   dest=0x80000000, src=1)
                self.assertEqual(m.xmm[1] & 0xFFFFFFFF, 1)

    def test_self_and_memory_source(self):
        for tool in TOOLS:
            for op, code in OPS.items():
                with self.subTest(tool=tool.__name__, op=op):
                    m, _ = self.run_op(tool, [0x66, 0x0F, 0x38, code, 0xC9],
                                       dest=A)
                    self.assertEqual(m.xmm[1], expected(op, A, A))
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
                row = tool.decode(window([0x66, 0x45, 0x0F, 0x38, 0x38, 0xCA]), 0)
                machine.step(row)
                self.assertEqual((row.size, machine.xmm[9]),
                                 (6, expected("pminsb", A, B)))
                for raw in ([0x0F, 0x38, 0x38, 0xCA],
                            [0xF2, 0x66, 0x0F, 0x38, 0x38, 0xCA],
                            [0xF3, 0x66, 0x0F, 0x38, 0x38, 0xCA],
                            [0x66, 0xF2, 0x0F, 0x38, 0x38, 0xCA],
                            [0x66, 0x0F, 0x38, 0x17, 0xCA]):
                    with self.assertRaises(tool.EvidenceError):
                        tool.decode(window(raw), 0)


if __name__ == "__main__":
    unittest.main()
