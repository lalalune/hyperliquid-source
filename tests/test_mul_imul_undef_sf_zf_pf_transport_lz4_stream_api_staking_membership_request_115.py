#!/usr/bin/env python3
"""MUL/IMUL undefined SF/ZF/PF (DIV/IDIV: all flags) in two tools (#115).

Multiplies occur in the bodies both tools model (transport_lz4_stream_api
LZ4_compressBound 0x62e5bf0: 48 69 c0 81 80 80 80 imul at 0x62e5c03,
LZ4_loadDict 0x62e5cd0: 48 0f af c7 imul at 0x62e5d55;
staking_membership_request snapshot lookup 0x36c8430: 48 6b ca 38 imul
at 0x36c8510, 48 6b c2/c9/d7 68 at 0x36c85b9/0x36c85c0/0x36c85c7).
For MUL/IMUL only CF/OF are defined; SF/ZF/PF are undefined, and for
DIV/IDIV every status flag is undefined (Intel SDM). The transport
interpreter set CF/OF but left SF/ZF/PF stale (all flags stale after
div/idiv); the staking interpreter poisoned only PF. A later je/js/jp
silently consumed an invented flag value as if it were defined.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import staking_membership_request115 as staking  # noqa: E402
import transport_lz4_stream_api_115 as transport  # noqa: E402


def transport_machine():
    m = transport.Machine(None, 0, 1 << 62)
    m.flags.update(zf=1, sf=1, cf=1, of=1, pf=1)  # stale pre-multiply values
    return m


def staking_machine():
    m = staking.Machine(None)
    m.cf = m.zf = m.sf = m.of = m.pf = True
    return m


class TransportMulImulUndef(unittest.TestCase):
    def test_imul3_poisons_sf_zf_pf_keeps_cf_of(self):
        m = transport_machine()
        m.regs[1] = 1 << 62
        m.step(transport.Insn(0x1000, 7, "imul3", 64, ("r", 0), ("r", 1),
                              imm=4))
        self.assertEqual(m.flags["cf"], 1)  # overflow: defined
        self.assertEqual(m.flags["of"], 1)
        for name in ("sf", "zf", "pf"):
            self.assertIsNone(m.flags[name], name)
        for cc in ("e", "s", "p", "le", "g"):
            with self.assertRaises(transport.Fault, msg=cc):
                m.cond(cc)
        self.assertEqual(m.cond("b"), 1)  # CF still readable

    def test_mul_poisons_sf_zf_pf(self):
        m = transport_machine()
        m.regs[0], m.regs[1] = 6, 7
        m.step(transport.Insn(0x1000, 3, "mul", 64, ("r", 1)))
        self.assertEqual(m.regs[0], 42)
        self.assertEqual((m.flags["cf"], m.flags["of"]), (0, 0))
        for name in ("sf", "zf", "pf"):
            self.assertIsNone(m.flags[name], name)
        with self.assertRaises(transport.Fault):
            m.cond("ne")

    def test_div_poisons_all_flags_and_cmp_restores(self):
        m = transport_machine()
        m.regs[0], m.regs[2], m.regs[1] = 20, 0, 4
        m.step(transport.Insn(0x1000, 3, "div", 64, ("r", 1)))
        self.assertEqual((m.regs[0], m.regs[2]), (5, 0))
        for name in ("cf", "of", "sf", "zf", "pf"):
            self.assertIsNone(m.flags[name], name)
        for cc in ("b", "o", "e", "s", "p"):
            with self.assertRaises(transport.Fault, msg=cc):
                m.cond(cc)
        m.regs[0] = 42
        m.step(transport.Insn(0x1003, 4, "cmp", 64, ("r", 0), ("i", 0), imm=42))
        self.assertEqual(m.cond("e"), 1)
        self.assertEqual(m.cond("ae"), 1)

    def test_unknown_condition_faults_defined_and_poisoned(self):
        m = transport_machine()
        with self.assertRaises(transport.Fault):
            m.cond("xx")
        m.regs[0], m.regs[1] = 6, 7
        m.step(transport.Insn(0x1000, 3, "mul", 64, ("r", 1)))
        for name in ("sf", "zf", "pf"):
            self.assertIsNone(m.flags[name], name)
        with self.assertRaises(transport.Fault):
            m.cond("xx")
        self.assertEqual(m.cond("ae"), 1)  # known cc still lazy (CF=0 defined)


class StakingMulImulUndef(unittest.TestCase):
    def test_imul3_poisons_sf_zf_pf_keeps_cf_of(self):
        m = staking_machine()
        m.regs[1] = 3
        m.step(staking.Insn(0x1000, 4, "imul3", a=("r", 0), b=("r", 1),
                            width=8, target=0x38))
        self.assertEqual(m.regs[0], 3 * 0x38)
        self.assertIs(m.cf, False)
        self.assertIs(m.of, False)
        for name in ("sf", "zf", "pf"):
            self.assertIsNone(getattr(m, name), name)
        for code in (4, 8, 10, 14):  # je, js, jp, jle
            with self.assertRaises(staking.Halt, msg=str(code)):
                m.condition(code)
        self.assertTrue(m.condition(3))  # jae: CF defined

    def test_mul_poisons_sf_zf_pf(self):
        m = staking_machine()
        m.regs[staking.RAX], m.regs[1] = 6, 7
        m.step(staking.Insn(0x1000, 3, "mul", a=("r", 1), width=8))
        self.assertEqual(m.regs[staking.RAX], 42)
        self.assertIs(m.cf, False)
        for name in ("sf", "zf", "pf"):
            self.assertIsNone(getattr(m, name), name)
        with self.assertRaises(staking.Halt):
            m.condition(5)  # jne

    def test_div_poisons_all_flags_and_cmp_restores(self):
        m = staking_machine()
        m.regs[staking.RAX], m.regs[staking.RDX], m.regs[1] = 20, 0, 4
        m.step(staking.Insn(0x1000, 3, "div", a=("r", 1), width=8))
        self.assertEqual(m.regs[staking.RAX], 5)
        for name in ("cf", "of", "sf", "zf", "pf"):
            self.assertIsNone(getattr(m, name), name)
        for code in (2, 0, 4, 8, 10):  # jb, jo, je, js, jp
            with self.assertRaises(staking.Halt, msg=str(code)):
                m.condition(code)
        m.regs[0] = 42
        m.step(staking.Insn(0x1003, 4, "cmp", a=("r", 0), b=("i", 42), width=8))
        self.assertTrue(m.condition(4))  # je again defined
        self.assertTrue(m.condition(3))  # jae


if __name__ == "__main__":
    unittest.main()
