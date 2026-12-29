#!/usr/bin/env python3
"""AND/OR/XOR/TEST undefined AF in transport-registry-map / vaults-transfer-wrappers (#115).

Logic ops occur in the pinned bodies of both tools
(transport_registry_map_115 RESERVE 0x47642d0: 48 83 e1 f8 and rcx,-8
at 0x4764308, 83 e0 08 and eax,8 at 0x4764334 and 48 85 d2 test rdx,rdx
at 0x476434b; vaults_transfer_wrappers_115 DROP_D 0x44e0810:
48 85 f6 test rsi,rsi at 0x44e0874 and 31 d2 xor edx,edx at 0x44e0883).
AND/OR/XOR/TEST define CF=OF=0, SF, ZF and PF; AF is undefined
(Intel SDM). Both interpreters' set_logic never touched AF (AF was
not even initialised), so AF silently kept a stale value -- or raised
AttributeError -- instead of being poisoned as undefined. The same
stale-flag bug applied to mul/imul (SF/ZF/PF/AF undefined) and
div (all status flags undefined).
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import transport_registry_map_115 as transport  # noqa: E402
import vaults_transfer_wrappers_115 as vaults  # noqa: E402

MODULES = (transport, vaults)


def run_op(mod, op, left, right):
    machine = mod.Machine(None)
    machine.regs[0] = left
    machine.regs[1] = right
    machine.af = True  # stale defined value from a previous instruction
    machine.cf = machine.of = True
    machine.step(mod.Insn(0x1000, 2, op, ("r", 0), ("r", 1), 8))
    return machine


class LogicUndefAf(unittest.TestCase):
    def test_logic_ops_poison_af_both(self):
        cases = [
            ("xor", 0xFF, 0xFF, 0),
            ("and", 0xF0, 0x0F, 0),
            ("or", 0xF0, 0x0F, 0xFF),
            ("test", 0xF0, 0x0F, 0xF0),  # test does not write back
        ]
        for mod in MODULES:
            for op, left, right, expected in cases:
                m = run_op(mod, op, left, right)
                self.assertEqual(m.regs[0], expected, (mod.__name__, op))
                self.assertFalse(m.cf, (mod.__name__, op))
                self.assertFalse(m.of, (mod.__name__, op))
                self.assertIsNone(m.af, (mod.__name__, op))

    def test_defined_sf_zf_pf_both(self):
        for mod in MODULES:
            m = run_op(mod, "xor", 5, 5)
            self.assertTrue(m.zf, mod.__name__)
            self.assertFalse(m.sf, mod.__name__)
            self.assertTrue(m.pf, mod.__name__)  # 0: even parity
            m = run_op(mod, "or", 1 << 63, 0)
            self.assertTrue(m.sf, mod.__name__)
            self.assertFalse(m.zf, mod.__name__)
            self.assertIsNone(m.af, mod.__name__)

    def test_af_initialised_both(self):
        for mod in MODULES:
            self.assertIs(mod.Machine(None).af, False, mod.__name__)

    def test_later_cmp_add_and_neg_restore_defined_af_both(self):
        for mod in MODULES:
            m = run_op(mod, "xor", 5, 5)
            m.regs[0] = 0x1F
            m.step(mod.Insn(0x1003, 3, "cmp", ("r", 0), ("r", 0), 8))
            self.assertIs(m.af, False, mod.__name__)
            m = run_op(mod, "xor", 5, 5)
            m.regs[0] = 0x0F
            m.regs[1] = 0x01
            m.step(mod.Insn(0x1003, 3, "add", ("r", 0), ("r", 1), 8))
            self.assertEqual(m.regs[0], 0x10, mod.__name__)
            self.assertIs(m.af, True, mod.__name__)  # carry out of bit 3
            # NEG AF is defined (borrow out of bit 3), not poisoned.
            m = run_op(mod, "xor", 5, 5)
            m.regs[0] = 0x01
            m.step(mod.Insn(0x1003, 3, "neg", ("r", 0), None, 8))
            self.assertIs(m.af, True, mod.__name__)

    def test_mul_div_poison_undefined_flags_both(self):
        for mod in MODULES:
            # mul: CF/OF defined, SF/ZF/PF/AF undefined.
            m = mod.Machine(None)
            m.regs[0] = 3  # RAX
            m.regs[1] = 4
            m.sf = m.zf = m.pf = m.af = True
            m.step(mod.Insn(0x1000, 2, "mul", ("r", 1), None, 8))
            self.assertEqual(m.regs[0], 12, mod.__name__)
            self.assertFalse(m.cf, mod.__name__)
            self.assertIsNone(m.sf, mod.__name__)
            self.assertIsNone(m.zf, mod.__name__)
            self.assertIsNone(m.pf, mod.__name__)
            self.assertIsNone(m.af, mod.__name__)
            # div: all status flags undefined.
            m = mod.Machine(None)
            m.regs[0] = 13  # RAX
            m.regs[2] = 0  # RDX
            m.regs[1] = 4
            m.cf = m.of = m.sf = m.zf = m.pf = m.af = True
            m.step(mod.Insn(0x1000, 2, "div", ("r", 1), None, 8))
            self.assertEqual(m.regs[0], 3, mod.__name__)
            self.assertEqual(m.regs[2], 1, mod.__name__)
            for flag in ("cf", "of", "sf", "zf", "pf", "af"):
                self.assertIsNone(getattr(m, flag), (mod.__name__, flag))

    def test_pushf_popf_af_transport_registry_map(self):
        m = transport.Machine(None)
        m.regs[0] = 0x0F
        m.regs[1] = 0x01
        m.step(transport.Insn(0x1000, 3, "add", ("r", 0), ("r", 1), 8))
        self.assertIs(m.af, True)  # carry out of bit 3
        m.regs[4] = transport.STACK_TOP - 0x100
        rsp = m.regs[4]
        m.step(transport.Insn(0x1003, 1, "pushf", None, None, 8))
        self.assertTrue(m.memory.read(rsp - 8, 8) & 0x010)  # AF bit 4
        m.af = False
        m.step(transport.Insn(0x1004, 1, "popf", None, None, 8))
        self.assertIs(m.af, True)
        # Poisoned AF must not materialise as a defined 0.
        m = run_op(transport, "xor", 5, 5)
        self.assertIsNone(m.af)
        with self.assertRaises(transport.Halt):
            m.step(transport.Insn(0x1005, 1, "pushf", None, None, 8))


if __name__ == "__main__":
    unittest.main()
