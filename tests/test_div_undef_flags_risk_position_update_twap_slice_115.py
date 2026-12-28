#!/usr/bin/env python3
"""DIV/IDIV undefined status flags in risk-position-update / twap-slice (#115).

Divide instructions occur in the named bodies of both tools
(risk_position_update115 body 0x448bc30: 49 f7 f2 div r10 at
0x448c095; twap_slice_115 body 0x5a305e0: 48 f7 f1 div rcx at
0x5a30bab, f7 f1 div ecx at 0x5a30bb5, f7 f6 div esi at 0x5a30ec5).
DIV and IDIV define no status flags: CF/OF/SF/ZF/AF/PF are all
undefined (Intel SDM). risk_position_update left every flag stale
after div; twap_slice poisoned only PF after div/idiv, leaving
CF/OF/SF/ZF stale, so a later jcc/setcc/cmov/adc/sbb silently
consumed a flag value the hardware never promised.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import risk_position_update115 as risk  # noqa: E402
import twap_slice_115 as twap  # noqa: E402

MODULES = (risk, twap)


def run(mod, hexbytes, rax=100, rdx=0, rcx=7):
    machine = mod.Machine(None)
    machine.regs[mod.RAX] = rax
    machine.regs[mod.RDX] = rdx
    machine.regs[mod.RCX] = rcx
    machine.regs[mod.RSP] = mod.STACK_TOP - 0x100
    machine.cf = machine.of = machine.sf = machine.zf = machine.pf = True
    step(mod, machine, hexbytes)
    return machine


def step(mod, machine, hexbytes):
    row = mod.decode(
        lambda va, n: bytes.fromhex(hexbytes).ljust(16, b"\x90")[:n], 0x1000)
    return machine.step(row)


class DivUndefFlags(unittest.TestCase):
    def test_div_poisons_all_status_flags_both(self):
        for mod in MODULES:
            m = run(mod, "48f7f1")  # div rcx: 100 / 7
            self.assertEqual(m.regs[mod.RAX], 14, mod.__name__)
            self.assertEqual(m.regs[mod.RDX], 2, mod.__name__)
            for flag in ("cf", "of", "sf", "zf", "pf"):
                self.assertIsNone(getattr(m, flag), (mod.__name__, flag))

    def test_idiv_poisons_all_status_flags_twap(self):
        m = run(twap, "48f7f9", rax=100)  # idiv rcx
        self.assertEqual(m.regs[twap.RAX], 14)
        for flag in ("cf", "of", "sf", "zf", "pf"):
            self.assertIsNone(getattr(m, flag), flag)

    def test_condition_and_adc_on_undefined_flags_halt_both(self):
        for mod in MODULES:
            m = run(mod, "48f7f1")  # div rcx
            for code in range(16):  # every cc reads a status flag
                with self.assertRaises(mod.Halt,
                                       msg="%s cc=%d" % (mod.__name__, code)):
                    m.condition(code)
            with self.assertRaises(mod.Halt, msg=mod.__name__):
                step(mod, m, "4811c0")  # adc rax,rax reads CF

    def test_later_cmp_restores_defined_flags_both(self):
        for mod in MODULES:
            m = run(mod, "48f7f1")  # div rcx
            step(mod, m, "4839c0")  # cmp rax,rax
            self.assertIs(m.cf, False, mod.__name__)
            self.assertIs(m.of, False, mod.__name__)
            self.assertIs(m.sf, False, mod.__name__)
            self.assertIs(m.zf, True, mod.__name__)
            self.assertIs(m.pf, True, mod.__name__)
            self.assertTrue(m.condition(4), mod.__name__)  # je


if __name__ == "__main__":
    unittest.main()
