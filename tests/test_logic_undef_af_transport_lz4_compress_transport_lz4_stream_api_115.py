#!/usr/bin/env python3
"""AND/OR/XOR/TEST undefined AF in transport-lz4-compress / -stream-api (#115).

Logic ops occur in the pinned bodies of both tools
(transport_lz4_compress_115 match counter 0x477e7c0: 4d 85 ff
test r15,r15 at 0x477e80d and 45 31 f6 xor r14d,r14d at 0x477e81a;
transport_lz4_stream_api_115 LZ4_initStream 0x62e5c20: 31 c0
xor eax,eax at 0x62e5c24 and 48 85 ff test rdi,rdi at 0x62e5c2f).
AND/OR/XOR/TEST define CF=OF=0, SF, ZF and PF; AF is undefined
(Intel SDM). Neither interpreter's set_logic ever touched AF (AF was
not even initialised), so AF silently kept a stale value -- or was
missing entirely -- instead of being poisoned as undefined. AF stays
defined for add/sub/cmp/inc/dec/neg (low-nibble carry/borrow).
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import transport_lz4_compress_115 as compress  # noqa: E402
import transport_lz4_stream_api_115 as stream  # noqa: E402


def run_compress(op, left, right):
    m = compress.Machine(None)
    m.regs[0] = left
    m.regs[1] = right
    m.af = True  # stale defined value from a previous instruction
    m.cf = m.of = True
    if op == "neg":
        m.step(compress.Insn(0x1000, 3, op, ("r", 0), None, 8))
    else:
        m.step(compress.Insn(0x1000, 2, op, ("r", 0), ("r", 1), 8))
    return m.regs[0], m.cf, m.of, m.zf, m.sf, m.pf, m.af


def run_stream(op, left, right):
    m = stream.Machine(None, 0, 0)
    m.regs[0] = left
    m.regs[1] = right
    m.flags["af"] = 1  # stale defined value
    m.flags["cf"] = m.flags["of"] = 1
    if op == "neg":
        m.step(stream.Insn(0x1000, 3, op, bits=64, dst=("r", 0)))
    else:
        m.step(stream.Insn(0x1000, 2, op, bits=64, dst=("r", 0), src=("r", 1)))
    f = m.flags
    return (m.regs[0], bool(f["cf"]), bool(f["of"]), bool(f["zf"]),
            bool(f["sf"]), bool(f["pf"]), f["af"])


RUNNERS = (run_compress, run_stream)


class LogicUndefAf(unittest.TestCase):
    def test_logic_ops_poison_af_both(self):
        cases = [
            ("xor", 0xFF, 0xFF, 0),
            ("and", 0xF0, 0x0F, 0),
            ("or", 0xF0, 0x0F, 0xFF),
            ("test", 0xF0, 0x0F, 0xF0),  # test does not write back
        ]
        for run in RUNNERS:
            for op, left, right, expected in cases:
                reg, cf, of, zf, sf, pf, af = run(op, left, right)
                self.assertEqual(reg, expected, (run.__name__, op))
                self.assertFalse(cf, (run.__name__, op))
                self.assertFalse(of, (run.__name__, op))
                self.assertIsNone(af, (run.__name__, op))

    def test_defined_sf_zf_pf_both(self):
        for run in RUNNERS:
            reg, cf, of, zf, sf, pf, af = run("xor", 5, 5)
            self.assertTrue(zf, run.__name__)
            self.assertFalse(sf, run.__name__)
            self.assertTrue(pf, run.__name__)  # 0: even parity
            reg, cf, of, zf, sf, pf, af = run("or", 1 << 63, 0)
            self.assertTrue(sf, run.__name__)
            self.assertFalse(zf, run.__name__)
            self.assertIsNone(af, run.__name__)

    def test_af_initialised_both(self):
        self.assertIs(compress.Machine(None).af, False)
        self.assertEqual(stream.Machine(None, 0, 0).flags["af"], 0)

    def test_later_cmp_add_neg_restore_defined_af_both(self):
        for run in RUNNERS:
            # cmp 0x1f,0x1f: no low-nibble borrow, AF defined 0.
            self.assertIn(run("cmp", 0x1F, 0x1F)[6], (False, 0), run.__name__)
            # add 0x0f+0x01: carry out of bit 3, AF defined 1.
            reg, cf, of, zf, sf, pf, af = run("add", 0x0F, 0x01)
            self.assertEqual(reg, 0x10, run.__name__)
            self.assertIn(af, (True, 1), run.__name__)
            self.assertNotIn(af, (False, 0, None), run.__name__)
            # NEG AF is defined (borrow out of bit 3), not undefined.
            self.assertNotIn(run("neg", 0x01, 0)[6], (False, 0, None),
                             run.__name__)
            self.assertIn(run("neg", 0x10, 0)[6], (False, 0), run.__name__)

    def test_mul_div_poison_af_pf_both(self):
        # Compress copy: mul/imul1/imul2/imul3/div.
        for op in ("mul", "imul1", "imul2"):
            m = compress.Machine(None)
            m.regs[0], m.regs[1] = 6, 7
            m.af = m.pf = True
            a = ("r", 1) if op != "imul2" else ("r", 0)
            m.step(compress.Insn(0x1000, 3, op, a, ("r", 1), 8))
            self.assertEqual(m.regs[0], 42, op)
            self.assertIsNone(m.af, op)
            self.assertIsNone(m.pf, op)
        m = compress.Machine(None)
        m.regs[1] = 6
        m.af = m.pf = True
        m.step(compress.Insn(0x1000, 4, "imul3", ("r", 0), ("r", 1), 8, target=7))
        self.assertEqual((m.regs[0], m.af, m.pf), (42, None, None))
        m = compress.Machine(None)
        m.regs[0], m.regs[1], m.regs[2] = 42, 7, 0
        m.af = m.pf = True
        m.step(compress.Insn(0x1000, 3, "div", ("r", 1), None, 8))
        self.assertEqual((m.regs[0], m.af, m.pf), (6, None, None))
        # Stream copy: mul/imul1/div/idiv via step_muldiv, imul2/imul3.
        for op in ("mul", "imul1"):
            m = stream.Machine(None, 0, 0)
            m.regs[0], m.regs[1] = 6, 7
            m.flags["af"] = m.flags["pf"] = 1
            m.step(stream.Insn(0x1000, 3, op, bits=64, dst=("r", 1)))
            self.assertEqual(m.regs[0], 42, op)
            self.assertIsNone(m.flags["af"], op)
            self.assertIsNone(m.flags["pf"], op)
        for op in ("div", "idiv"):
            m = stream.Machine(None, 0, 0)
            m.regs[0], m.regs[1], m.regs[2] = 42, 7, 0
            m.flags["af"] = m.flags["pf"] = 1
            m.step(stream.Insn(0x1000, 3, op, bits=64, dst=("r", 1)))
            self.assertEqual(m.regs[0], 6, op)
            self.assertIsNone(m.flags["af"], op)
            self.assertIsNone(m.flags["pf"], op)
        m = stream.Machine(None, 0, 0)
        m.regs[0], m.regs[1] = 6, 7
        m.flags["af"] = m.flags["pf"] = 1
        m.step(stream.Insn(0x1000, 3, "imul2", bits=64, dst=("r", 0), src=("r", 1)))
        self.assertEqual((m.regs[0], m.flags["af"], m.flags["pf"]), (42, None, None))
        m = stream.Machine(None, 0, 0)
        m.regs[1] = 6
        m.flags["af"] = m.flags["pf"] = 1
        m.step(stream.Insn(0x1000, 4, "imul3", bits=64, dst=("r", 0), src=("r", 1), imm=7))
        self.assertEqual((m.regs[0], m.flags["af"], m.flags["pf"]), (42, None, None))


if __name__ == "__main__":
    unittest.main()
