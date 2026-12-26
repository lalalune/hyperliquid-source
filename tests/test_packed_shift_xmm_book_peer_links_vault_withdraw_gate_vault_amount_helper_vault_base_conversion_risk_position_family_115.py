"""Packed shifts by xmm/m128 count (66 0F D1/E1/F1/D2/E2/F2/D3/F3)."""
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
OPS = {"psrlw": 0xD1, "psraw": 0xE1, "psllw": 0xF1, "psrld": 0xD2,
       "psrad": 0xE2, "pslld": 0xF2, "psrlq": 0xD3, "psllq": 0xF3}
VALUE = 0x8001800280038004_8005800680078008


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


def shifted(op, value, count):
    bits = {"w": 16, "d": 32, "q": 64}[op[-1]]
    out = 0
    for shift in range(0, 128, bits):
        lane = (value >> shift) & ((1 << bits) - 1)
        if op[2] == "a":
            lane = ((lane - (1 << bits) if lane >> (bits - 1) else lane)
                    >> count) & ((1 << bits) - 1)
        elif count >= bits:
            lane = 0
        elif op[2] == "l":
            lane = lane << count & ((1 << bits) - 1)
        else:
            lane >>= count
        out |= lane << shift
    return out


class PackedShiftByXmmTests(unittest.TestCase):
    def run_op(self, tool, raw, dest=VALUE, src=0):
        machine = tool.Machine(None)
        machine.xmm[1] = dest
        machine.xmm[2] = src
        machine.cf = machine.zf = True
        row = tool.decode(window(raw), 0)
        machine.step(row)
        self.assertTrue(machine.cf and machine.zf)
        return machine, row

    def test_decode_and_counts(self):
        for tool in TOOLS:
            for op, code in OPS.items():
                bits = {"w": 16, "d": 32, "q": 64}[op[-1]]
                for count in (0, 1, bits - 1, bits, 1 << 63):
                    with self.subTest(tool=tool.__name__, op=op, count=count):
                        # Count is the low qword only: high bits ignored.
                        machine, row = self.run_op(
                            tool, [0x66, 0x0F, code, 0xCA],
                            src=count | (0xDEAD << 64))
                        self.assertEqual((row.op, row.size, row.a, row.b),
                                         (op, 4, ("x", 1), ("x", 2)))
                        self.assertEqual(machine.xmm[1],
                                         shifted(op, VALUE, count))

    def test_self_source(self):
        for tool in TOOLS:
            for op, code in OPS.items():
                with self.subTest(tool=tool.__name__, op=op):
                    value = (VALUE & ~((1 << 64) - 1)) | 3
                    machine, _ = self.run_op(tool, [0x66, 0x0F, code, 0xC9],
                                             dest=value)
                    self.assertEqual(machine.xmm[1], shifted(op, value, 3))

    def test_memory_source(self):
        for tool in TOOLS:
            for op, code in OPS.items():
                with self.subTest(tool=tool.__name__, op=op):
                    machine = tool.Machine(None)
                    machine.xmm[1] = VALUE
                    addr = machine.memory.stack_base
                    machine.regs[0] = addr
                    machine.memory.write(addr, 16, 5)
                    machine.step(tool.decode(
                        window([0x66, 0x0F, code, 0x08]), 0))
                    self.assertEqual(machine.xmm[1], shifted(op, VALUE, 5))

    def test_rex_and_prefixes(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                machine = tool.Machine(None)
                machine.xmm[9], machine.xmm[10] = VALUE, 4
                row = tool.decode(window([0x66, 0x45, 0x0F, 0xD1, 0xCA]), 0)
                machine.step(row)
                self.assertEqual((row.size, machine.xmm[9]),
                                 (5, shifted("psrlw", VALUE, 4)))
                for raw in ([0x0F, 0xD1, 0xCA], [0xF2, 0x66, 0x0F, 0xD1, 0xCA],
                            [0xF3, 0x66, 0x0F, 0xD1, 0xCA],
                            [0x66, 0xF2, 0x0F, 0xD1, 0xCA]):
                    with self.assertRaises(tool.EvidenceError):
                        tool.decode(window(raw), 0)

    def test_imm8_word_forms_still_work(self):
        for tool in TOOLS:
            with self.subTest(tool=tool.__name__):
                machine, row = self.run_op(tool, [0x66, 0x0F, 0x71, 0xD1, 4])
                self.assertEqual((row.op, machine.xmm[1]),
                                 ("psrlw", shifted("psrlw", VALUE, 4)))


if __name__ == "__main__":
    unittest.main()
