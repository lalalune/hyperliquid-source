import pathlib
import sys
import types
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import decimal_scaled_u64 as core  # noqa: E402
import json_pretty_writers_115 as json_tool  # noqa: E402
import ledger_maps_115 as ledger  # noqa: E402

BASE = 0x1000


def json_step(code, regs):
    data = bytes(code) + b"\x90" * 16
    image = types.SimpleNamespace(
        data=data,
        slots={},
        fetch=lambda va: core.decode(data, va - BASE, va),
    )
    m = json_tool.Emu.__new__(json_tool.Emu)
    core.Machine.__init__(m, image)
    m.hooks = {}
    m.log = []
    m.pc = BASE
    m.flags = [True, False, True, False, True]
    for reg, value in regs.items():
        m.set_reg(reg, value)
    m.step()
    return m


def ledger_run(code, regs):
    data = bytes(code) + b"\xc3" + b"\x90" * 16
    insns, i = [], 0
    while True:
        ins = ledger.decode_one(data, i, BASE + i)
        insns.append(ins)
        i += ins.size
        if ins.op == "ret":
            break
    m = ledger.Machine(None, insns)
    m.regs[4] = 0x8000
    m.cf, m.zf, m.sf, m.of, m.pf = True, False, True, False, True
    for reg, value in regs.items():
        m.regs[reg] = value
    m.run(BASE)
    return m


class BswapTests(unittest.TestCase):
    """BSWAP 0F C8+rd was unmodelled in both tools (node #115).

    json_pretty_writers inherits the shared evaluator, whose decoder
    lengths 0F C8..CF (PLAIN_TWO) but whose two_byte has no arm for
    them; ledger_maps raised "unlisted opcode 0f c8". BSWAP reverses
    the operand bytes: REX.W selects r64, otherwise r32 zero-extends,
    REX.B extends rd, flags are untouched, and 66h without REX.W
    (undefined-result r16 form) stays refused.
    """

    def test_bswap_r32_zero_extends(self):
        # 0f c8 = bswap eax; upper bits of rax must clear.
        m = json_step([0x0F, 0xC8], {0: 0xDEADBEEF01020304})
        self.assertEqual(m.regs[0], 0x04030201)
        self.assertEqual(m.pc, BASE + 2)
        self.assertEqual(m.flags, [True, False, True, False, True])
        m = ledger_run([0x0F, 0xC8], {0: 0xDEADBEEF01020304})
        self.assertEqual(m.regs[0], 0x04030201)
        self.assertEqual((m.cf, m.zf, m.sf, m.of, m.pf),
                         (True, False, True, False, True))

    def test_bswap_r64_rex_w(self):
        # 48 0f c9 = bswap rcx (full 64-bit reversal).
        m = json_step([0x48, 0x0F, 0xC9], {1: 0x0102030405060708})
        self.assertEqual(m.regs[1], 0x0807060504030201)
        m = ledger_run([0x48, 0x0F, 0xC9], {1: 0x0102030405060708})
        self.assertEqual(m.regs[1], 0x0807060504030201)

    def test_bswap_rex_b_extends_rd(self):
        # 49 0f ca = bswap r10; 41 0f c8 = bswap r8d.
        m = json_step([0x49, 0x0F, 0xCA], {10: 0x0102030405060708, 2: 0x11})
        self.assertEqual(m.regs[10], 0x0807060504030201)
        self.assertEqual(m.regs[2], 0x11)
        m = ledger_run([0x41, 0x0F, 0xC8], {8: 0xFFFFFFFFA1B2C3D4, 0: 0x22})
        self.assertEqual(m.regs[8], 0xD4C3B2A1)
        self.assertEqual(m.regs[0], 0x22)

    def test_bswap_r16_refused(self):
        # 66 0f c8 without REX.W: undefined result, fail closed.
        with self.assertRaises(core.ToolError):
            json_step([0x66, 0x0F, 0xC8], {0: 0x01020304})
        with self.assertRaises(ledger.EvidenceError):
            ledger.decode_one(bytes([0x66, 0x0F, 0xC8]) + b"\x90" * 16, 0, BASE)

    def test_ledger_decode_shape(self):
        row = ledger.decode_one(bytes([0x48, 0x0F, 0xCF]) + b"\x90" * 16, 0, BASE)
        self.assertEqual((row.op, row.ops, row.width, row.size),
                         ("bswap", (("r", 7, 64),), 64, 3))


if __name__ == "__main__":
    unittest.main()
