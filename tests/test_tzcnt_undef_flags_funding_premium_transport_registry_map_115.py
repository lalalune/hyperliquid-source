#!/usr/bin/env python3
"""TZCNT undefined flags in funding-premium / transport-registry-map (#115).

TZCNT occurs in both pinned bodies (funding_premium115 body
0x3ed2180..0x3ed2274: f3 0f bc d3 tzcnt edx, ebx at 0x3ed21d5;
transport_registry_map_115 body 0x476f260..0x476f478: f3 0f bc cf
tzcnt ecx, edi at 0x476f31c; pinned hl-node sha256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).
TZCNT defines only CF (source == 0) and ZF (count == 0); OF, SF, AF
and PF are undefined (Intel SDM). Both interpreters set CF/ZF and
left the other flags holding the previous instruction's values (AF
was not even initialised), so a later jo/js/jp/jl/setcc/cmov silently
consumed stale state as if it were defined.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import funding_premium115 as funding  # noqa: E402
import transport_registry_map_115 as registry  # noqa: E402

# (module, pinned tzcnt bytes, source reg, dest reg, width bits)
CASES = (
    (funding, bytes.fromhex("f30fbcd3"), funding.RBX, funding.RDX, 32),
    (registry, bytes.fromhex("f30fbccf"), registry.RDI, registry.RCX, 32),
)
UNDEF = ("of", "sf", "af", "pf")


def step(mod, machine, hexbytes):
    row = mod.decode(
        lambda va, n: bytes.fromhex(hexbytes).ljust(16, b"\x90")[:n], 0x1000)
    return machine.step(row)


def run_tzcnt(case, value):
    mod, code, src, dst, bits = case
    machine = mod.Machine(None)
    machine.regs[src] = value
    machine.regs[mod.RSP] = mod.STACK_TOP - 0x100
    for flag in UNDEF + ("cf", "zf"):
        setattr(machine, flag, True)
    row = mod.decode(lambda va, n: code.ljust(16, b"\x90")[:n], 0x1000)
    machine.step(row)
    return machine


class TzcntUndefFlags(unittest.TestCase):
    def test_cf_zf_defined_undef_flags_poisoned_both(self):
        for case in CASES:
            mod, _, _, dst, bits = case
            m = run_tzcnt(case, 0x10)
            self.assertEqual(m.regs[dst] & 0xFFFFFFFF, 4, mod.__name__)
            self.assertFalse(m.cf, mod.__name__)
            self.assertFalse(m.zf, mod.__name__)
            for flag in UNDEF:
                self.assertIsNone(getattr(m, flag), (mod.__name__, flag))
            m = run_tzcnt(case, 0)
            self.assertEqual(m.regs[dst] & 0xFFFFFFFF, bits, mod.__name__)
            self.assertTrue(m.cf, mod.__name__)
            self.assertFalse(m.zf, mod.__name__)
            for flag in UNDEF:
                self.assertIsNone(getattr(m, flag), (mod.__name__, flag))
            m = run_tzcnt(case, 1)
            self.assertFalse(m.cf, mod.__name__)
            self.assertTrue(m.zf, mod.__name__)

    def test_undef_flag_conditions_halt_defined_work_both(self):
        for case in CASES:
            mod = case[0]
            m = run_tzcnt(case, 0x10)
            self.assertFalse(m.condition(2), mod.__name__)  # jb: CF defined
            self.assertTrue(m.condition(3), mod.__name__)   # jae
            self.assertFalse(m.condition(4), mod.__name__)  # je: ZF defined
            self.assertTrue(m.condition(5), mod.__name__)   # jne
            for code in (0, 8, 10, 12, 14):  # jo/js/jp/jl/jle
                with self.assertRaises(mod.Halt,
                                       msg="%s cc=%d" % (mod.__name__, code)):
                    m.condition(code)

    def test_seto_on_undef_of_halts_both(self):
        for case in CASES:
            mod = case[0]
            m = run_tzcnt(case, 0x10)
            with self.assertRaises(mod.Halt, msg=mod.__name__):
                step(mod, m, "0f90c0")  # seto al reads OF

    def test_later_cmp_restores_defined_flags_both(self):
        for case in CASES:
            mod = case[0]
            m = run_tzcnt(case, 0x10)
            step(mod, m, "4839c0")  # cmp rax, rax
            self.assertIs(m.cf, False, mod.__name__)
            self.assertIs(m.of, False, mod.__name__)
            self.assertIs(m.sf, False, mod.__name__)
            self.assertIs(m.zf, True, mod.__name__)
            self.assertIs(m.pf, True, mod.__name__)
            self.assertTrue(m.condition(4), mod.__name__)  # je

    def test_pushf_after_tzcnt_halts_and_af_roundtrips_registry(self):
        # funding_premium115 does not decode pushf/popf; registry does.
        m = run_tzcnt(CASES[1], 0x10)  # OF/SF/AF/PF poisoned
        with self.assertRaises(registry.Halt):
            step(registry, m, "9c")  # pushf reads the poisoned flags
        m = registry.Machine(None)
        m.regs[registry.RSP] = registry.STACK_TOP - 0x100
        m.af = True
        step(registry, m, "9c")  # pushf carries AF in bit 4
        self.assertTrue(m.memory.read(m.regs[registry.RSP], 8) & 0x10)
        m.af = False
        step(registry, m, "9d")  # popf restores AF
        self.assertIs(m.af, True)


if __name__ == "__main__":
    unittest.main()
