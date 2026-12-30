#!/usr/bin/env python3
"""Shift/rotate OF undefined for count > 1 in twap-slice / ledger-maps (#115).

Multi-bit shifts/rotates occur in the named bodies of both tools
(twap_slice_115 slice body 0x5a305e0: 48 c1 ee 35 shr rsi,0x35 at
0x5a308b6, 48 c1 fa 3f sar rdx,0x3f at 0x5a30924;
ledger_maps_115 hash20 body 0x4717440: 48 c1 e7 38 shl rdi,0x38 at
0x47174be, 48 c1 c2 0d rol rdx,0xd at 0x47174e0).
For SHL/SHR/SAR/SHLD/SHRD and ROL/ROR/RCL/RCR, OF is defined only when
the masked count is 1; for a count greater than 1 OF is undefined
(Intel SDM). The twap interpreter forced OF to False after a multi-bit
shift via set_logic and left OF stale after a multi-bit rotate or
SHLD/SHRD; the ledger interpreter left OF stale after both, so a later
jo/jl/setcc/cmov silently consumed an invented flag value.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import ledger_maps_115 as ledger  # noqa: E402
import twap_slice_115 as twap  # noqa: E402


def run_twap(hexbytes, rax=0x10, rdx=0x10):
    machine = twap.Machine(None)
    machine.regs[twap.RAX] = rax
    machine.regs[twap.RDX] = rdx
    machine.of = True  # stale/invented value must not survive
    row = twap.decode(
        lambda va, n: bytes.fromhex(hexbytes).ljust(16, b"\x90")[:n], 0x1000)
    machine.step(row)
    return machine


def run_ledger(hexbytes, rax=0x10, rdx=0x10):
    code = bytes.fromhex(hexbytes) + b"\xc3"  # ret
    ins = ledger.decode_one(code, 0, 0x1000)
    ret = ledger.decode_one(code, ins.size, 0x1000 + ins.size)
    machine = ledger.Machine(None, [ins, ret])
    machine.regs[0] = rax
    machine.regs[2] = rdx
    machine.regs[4] = 0x700000000000
    machine.of = True  # stale value must not survive
    machine.run(0x1000)
    return machine


class ShiftOfUndefCountGt1(unittest.TestCase):
    def test_multi_bit_shift_poisons_of_both(self):
        # shl rax,4 / shr edx,0x10 / sar rax,0x3f / shr rax,0x21
        for code in ("48c1e004", "c1ea10", "48c1f83f", "48c1e821"):
            self.assertIsNone(run_twap(code).of, ("twap", code))
            self.assertIsNone(run_ledger(code).of, ("ledger", code))
        m = run_twap("48c1e004")
        self.assertEqual(m.regs[twap.RAX], 0x100)
        self.assertIs(m.cf, False)
        self.assertIs(m.zf, False)
        self.assertEqual(run_ledger("48c1e004").regs[0], 0x100)

    def test_multi_bit_rotate_poisons_of_both(self):
        self.assertIsNone(run_twap("48c1c003").of)  # rol rax,3
        self.assertEqual(run_twap("48c1c003").regs[twap.RAX], 0x80)
        self.assertIsNone(run_ledger("48c1c20d").of)  # rol rdx,0xd (pinned form)

    def test_multi_bit_shld_poisons_of_twap(self):
        self.assertIsNone(run_twap("480fa4d004").of)  # shld rax,rdx,4

    def test_condition_on_undefined_of_halts_both(self):
        m = run_twap("48c1e004")  # shl rax,4
        for code in (0, 1, 12, 13, 14, 15):  # jo/jno/jl/jge/jle/jg
            with self.assertRaises(twap.Halt, msg="twap cc=%d" % code):
                m.condition(code)
        self.assertFalse(m.condition(2))  # jb: no OF
        self.assertFalse(m.condition(4))  # je: no OF
        m = run_ledger("48c1e004")
        for name in ("o", "no", "l", "ge", "le", "g"):
            with self.assertRaises(ledger.Unmodelled, msg="ledger cc=%s" % name):
                m.cond(name)
        self.assertFalse(m.cond("b"))
        self.assertFalse(m.cond("e"))

    def test_count_one_and_zero_of_unchanged_both(self):
        for run, reg in ((run_twap, twap.RAX), (run_ledger, 0)):
            m = run("48c1e001", rax=1 << 62)  # shl rax,1
            self.assertIs(m.of, True)
            m = run("48c1e000")  # shl rax,0: flags unchanged
            self.assertIs(m.of, True)
            m = run("48c1e004")
            self.assertIsNone(m.of)
        # cmp rax,rax restores a defined OF in both interpreters
        m = run_twap("48c1e004")
        row = twap.decode(
            lambda va, n: bytes.fromhex("4839c0").ljust(16, b"\x90")[:n], 0x1000)
        m.step(row)
        self.assertIs(m.of, False)
        self.assertFalse(m.condition(0))  # jo
        self.assertIs(run_ledger("4839c0").of, False)


if __name__ == "__main__":
    unittest.main()
