#!/usr/bin/env python3
"""TZCNT undefined flags in evm-keccak-ripemd / hl-quantities-deploy-dispatch (#115).

TZCNT occurs in the named bodies of both tools
(evm_keccak_ripemd_115 ABSORB 0x5cda910 / SQUEEZE 0x5cdad40:
f3 48 0f bc c8 tzcnt rcx,rax at 0x5cdb07e, 0x5cdb0d4, 0x5cdb578
and 0x5cdb5c2;
hl_quantities_deploy_dispatch_115 set-has 0x4ef42f0:
f3 41 0f bc fc tzcnt rdi,r12 at 0x4ef4746, 0x4ef48d6 and
0x4ef4af6, f3 0f bc d6 tzcnt edx,esi at 0x4ef4d58).
For TZCNT only CF (source == 0) and ZF (count == 0) are defined;
OF, SF, AF and PF are undefined (Intel SDM). Both interpreters set
CF/ZF and left OF/SF/PF stale, so a later jo/js/jp/jl/setcc/cmov
silently consumed an invented flag value.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import evm_keccak_ripemd_115 as keccak  # noqa: E402
import hl_quantities_deploy_dispatch_115 as quantities  # noqa: E402

MODULES = (keccak, quantities)


def run(mod, hexbytes, rax=0x20):
    machine = mod.Machine(None)
    machine.regs[mod.RAX] = rax
    machine.of = machine.sf = machine.pf = True  # stale values
    row = mod.decode(
        lambda va, n: bytes.fromhex(hexbytes).ljust(16, b"\x90")[:n], 0x1000)
    machine.step(row)
    return machine


class TzcntUndefFlags(unittest.TestCase):
    def test_tzcnt_poisons_of_sf_pf_both(self):
        for mod in MODULES:
            # tzcnt rcx,rax with rax=0x20: count 5, CF=0, ZF=0
            m = run(mod, "f3480fbcc8")
            self.assertEqual(m.regs[mod.RCX], 5, mod.__name__)
            self.assertIs(m.cf, False, mod.__name__)
            self.assertIs(m.zf, False, mod.__name__)
            self.assertIsNone(m.of, mod.__name__)
            self.assertIsNone(m.sf, mod.__name__)
            self.assertIsNone(m.pf, mod.__name__)
            # tzcnt ecx,eax (32-bit form) poisons too
            m = run(mod, "f30fbcc8")
            self.assertEqual(m.regs[mod.RCX] & 0xFFFFFFFF, 5, mod.__name__)
            self.assertIsNone(m.of, mod.__name__)
            self.assertIsNone(m.sf, mod.__name__)
            self.assertIsNone(m.pf, mod.__name__)

    def test_tzcnt_zero_and_one_defined_flags_both(self):
        for mod in MODULES:
            m = run(mod, "f3480fbcc8", rax=0)  # count 64, CF=1, ZF=0
            self.assertEqual(m.regs[mod.RCX], 64, mod.__name__)
            self.assertIs(m.cf, True, mod.__name__)
            self.assertIs(m.zf, False, mod.__name__)
            self.assertIsNone(m.of, mod.__name__)
            m = run(mod, "f3480fbcc8", rax=1)  # count 0, CF=0, ZF=1
            self.assertEqual(m.regs[mod.RCX], 0, mod.__name__)
            self.assertIs(m.cf, False, mod.__name__)
            self.assertIs(m.zf, True, mod.__name__)
            self.assertIsNone(m.sf, mod.__name__)

    def test_condition_on_undefined_flags_halts_both(self):
        for mod in MODULES:
            m = run(mod, "f3480fbcc8")  # tzcnt rcx,rax, rax=0x20
            # jo/jno/js/jns/jp/jnp/jl/jge/jle/jg read OF, SF or PF
            for code in (0, 1, 8, 9, 10, 11, 12, 13, 14, 15):
                with self.assertRaises(mod.Halt,
                                       msg="%s cc=%d" % (mod.__name__, code)):
                    m.condition(code)
            self.assertFalse(m.condition(2), mod.__name__)  # jb: CF only
            self.assertTrue(m.condition(3), mod.__name__)   # jae: CF only
            self.assertFalse(m.condition(4), mod.__name__)  # je: ZF only
            self.assertTrue(m.condition(5), mod.__name__)   # jne: ZF only

    def test_cmp_restores_defined_flags_both(self):
        for mod in MODULES:
            m = run(mod, "f3480fbcc8")
            row = mod.decode(
                lambda va, n: bytes.fromhex("4839c0").ljust(16, b"\x90")[:n],
                0x1000)
            m.step(row)  # cmp rax,rax restores OF/SF/PF
            self.assertIs(m.of, False, mod.__name__)
            self.assertIs(m.sf, False, mod.__name__)
            self.assertIs(m.pf, True, mod.__name__)
            self.assertFalse(m.condition(0), mod.__name__)  # jo


if __name__ == "__main__":
    unittest.main()
