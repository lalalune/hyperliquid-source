#!/usr/bin/env python3
"""MUL/IMUL undefined SF/ZF/PF in open-order-threshold / bridge-state (#115).

Multiplies occur in the bodies both tools model (open_order_threshold
bodies 0x5495210/0x5495680: 4c 69 e0 10 05 00 00 imul at
0x5495381/0x54957f1, 48 f7 e1 mul at 0x549553a/0x54959aa;
bridge_state_serializer copies 0x291e600/0x44d2370/0x5afb950:
48 6b f9 68 / 48 6b c0 68 / 48 6b ce 68 imul3 at +0x197/+0x19e/+0x1a5
of each copy). For MUL/IMUL only CF/OF are defined; SF/ZF/PF are
undefined (Intel SDM). Both interpreters set CF/OF but left SF/ZF/PF
stale from before the multiply, so a later je/js/jle/setcc silently
consumed an invented flag value as if it were defined.
"""
import sys
import types
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import bridge_state_serializer_115 as bridge  # noqa: E402
import open_order_threshold_115 as openord  # noqa: E402


def open_machine(insns):
    m = openord.Machine(None, insns)
    m.sf = m.zf = m.pf = True  # stale values a multiply must not preserve
    m.stops = frozenset({0x2000})
    return m


def bridge_machine(insns):
    image = types.SimpleNamespace(cache={i.va: i for i in insns})
    m = bridge.Machine(image, {})
    m.sf = m.zf = True
    m.pf = True
    return m


def binsn(va, op, length=4, **kw):
    kw.setdefault("size", 8)
    return bridge.B.Insn(va=va, op=op, length=length, **kw)


class MulImulUndefSfZfPf(unittest.TestCase):
    def test_open_imul_and_mul_poison_sf_zf_pf(self):
        stop = openord.Insn(0x2000, 1, "nop", (), 64, b"\x90")
        imul = openord.Insn(0x1000, 7, "imul",
                            (("r", 0, 64), ("r", 1, 64), ("i", 0x510)),
                            64, bytes.fromhex("4c69e010050000"))
        # fall through to the stop by placing it right after via jmp-less
        # layout: run stops when rip reaches 0x2000, so use a jmp.
        jmp = openord.Insn(0x1007, 5, "jmp", (("t", 0x2000),), 64, b"\xe9")
        m = open_machine([imul, jmp, stop])
        m.regs[1] = 3
        with self.assertRaises(openord.Stop):
            m.run(0x1000)
        self.assertEqual(m.regs[0], 3 * 0x510)
        self.assertIs(m.cf, False)
        self.assertIs(m.of, False)
        self.assertIsNone(m.sf)
        self.assertIsNone(m.zf)
        self.assertIsNone(m.pf)

        mul = openord.Insn(0x1000, 3, "mul", (("r", 1, 64),), 64,
                           bytes.fromhex("48f7e1"))
        jmp = openord.Insn(0x1003, 5, "jmp", (("t", 0x2000),), 64, b"\xe9")
        m = open_machine([mul, jmp, stop])
        m.regs[0] = 10000
        m.regs[1] = 3
        with self.assertRaises(openord.Stop):
            m.run(0x1000)
        self.assertEqual(m.regs[0], 30000)
        self.assertIsNone(m.sf)
        self.assertIsNone(m.zf)
        self.assertIsNone(m.pf)

    def test_open_condition_on_undefined_flags_raises(self):
        stop = openord.Insn(0x2000, 1, "nop", (), 64, b"\x90")
        imul = openord.Insn(0x1000, 7, "imul",
                            (("r", 0, 64), ("r", 1, 64), ("i", 0x510)),
                            64, bytes.fromhex("4c69e010050000"))
        jmp = openord.Insn(0x1007, 5, "jmp", (("t", 0x2000),), 64, b"\xe9")
        m = open_machine([imul, jmp, stop])
        m.regs[1] = 3
        with self.assertRaises(openord.Stop):
            m.run(0x1000)
        for name in ("e", "ne", "be", "a", "s", "ns", "p", "np",
                     "l", "ge", "le", "g"):
            with self.assertRaises(openord.Unmodelled, msg=name):
                m.cond(name)
        self.assertFalse(m.cond("o"))   # OF only
        self.assertTrue(m.cond("no"))
        self.assertFalse(m.cond("b"))   # CF only
        self.assertTrue(m.cond("ae"))

    def test_open_cmp_restores_defined_flags(self):
        stop = openord.Insn(0x2000, 1, "nop", (), 64, b"\x90")
        imul = openord.Insn(0x1000, 7, "imul",
                            (("r", 0, 64), ("r", 1, 64), ("i", 0x510)),
                            64, bytes.fromhex("4c69e010050000"))
        cmp_ = openord.Insn(0x1007, 3, "cmp",
                            (("r", 1, 64), ("r", 1, 64)), 64, b"\x48\x39\xc9")
        jmp = openord.Insn(0x100a, 5, "jmp", (("t", 0x2000),), 64, b"\xe9")
        m = open_machine([imul, cmp_, jmp, stop])
        m.regs[1] = 3
        with self.assertRaises(openord.Stop):
            m.run(0x1000)
        self.assertIs(m.zf, True)
        self.assertIs(m.sf, False)
        self.assertTrue(m.cond("e"))
        self.assertFalse(m.cond("s"))

    def test_bridge_imul3_poisons_sf_zf_pf(self):
        insns = [binsn(0x1000, "imul3", reg=0, rm=("reg", 1), imm=0x68),
                 binsn(0x1004, "ret", length=1)]
        m = bridge_machine(insns)
        m.regs[1] = 7
        m.run(0x1000)
        self.assertEqual(m.regs[0], 7 * 0x68)
        self.assertIs(m.cf, False)
        self.assertIs(m.of, False)
        self.assertIsNone(m.sf)
        self.assertIsNone(m.zf)
        self.assertIsNone(m.pf)

    def test_bridge_reader_on_undefined_flags_raises(self):
        for reader in (binsn(0x1004, "je", length=2, target=0x1006),
                       binsn(0x1004, "jle", length=2, target=0x1006),
                       binsn(0x1004, "setne", length=3, size=1,
                             rm=("reg", 2))):
            insns = [binsn(0x1000, "imul3", reg=0, rm=("reg", 1), imm=0x68),
                     reader,
                     binsn(0x1006 if reader.op != "setne" else 0x1007,
                           "ret", length=1)]
            m = bridge_machine(insns)
            m.regs[1] = 7
            with self.assertRaises(bridge.Reject, msg=reader.op):
                m.run(0x1000)

    def test_bridge_cmp_restores_defined_flags(self):
        insns = [binsn(0x1000, "imul3", reg=0, rm=("reg", 1), imm=0x68),
                 binsn(0x1004, "cmp", length=4, ext="imm",
                       rm=("reg", 0), imm=7 * 0x68),
                 binsn(0x1008, "ret", length=1)]
        m = bridge_machine(insns)
        m.regs[1] = 7
        m.run(0x1000)
        self.assertIs(m.zf, True)
        self.assertIs(m.sf, False)
        self.assertIsNotNone(m.pf)


if __name__ == "__main__":
    unittest.main()
