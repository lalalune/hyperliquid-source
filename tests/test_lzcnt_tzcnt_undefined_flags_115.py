#!/usr/bin/env python3
"""LZCNT/TZCNT undefined flags in two #115 emulators.

LZCNT/TZCNT define only CF (source was zero) and ZF (count was
zero); OF, SF, AF and PF are undefined. transport_peer_json_115
and vault_withdraw_gate_115 set only CF/ZF, so a following
js/jo/jp read whatever stale boolean an earlier instruction
left behind instead of failing.
"""
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import transport_peer_json_115 as transport  # noqa: E402
import vault_withdraw_gate_115 as vault  # noqa: E402

ENTRY = 0x1000
MODULES = (transport, vault)


def run(mod, raw, eax=1):
    code = bytes(raw) + b"\x90" * 16
    m = mod.Machine(object())
    m.regs[0] = eax
    m.sf = m.of = m.pf = True  # stale flags from an earlier compare
    row = mod.decode(lambda va, n: code[va - ENTRY:va - ENTRY + n], ENTRY)
    return m, m.step(row), code


def step_at(mod, m, code, va):
    row = mod.decode(lambda a, n: code[a - ENTRY:a - ENTRY + n], va)
    return m.step(row)


class LzcntTzcntUndefinedFlagsTests(unittest.TestCase):
    def test_lzcnt_poisons_undefined_and_js_refuses(self):
        for mod in MODULES:
            # lzcnt ecx, eax; js +0x10  -- ecx=31, CF=0, ZF=0 defined
            m, nxt, code = run(mod, [0xF3, 0x0F, 0xBD, 0xC8, 0x78, 0x10])
            self.assertEqual(m.regs[1], 31)
            self.assertFalse(m.cf)
            self.assertFalse(m.zf)
            self.assertIsNone(m.sf)
            self.assertIsNone(m.of)
            self.assertIsNone(m.pf)
            with self.assertRaises(mod.Halt):
                step_at(mod, m, code, nxt)

    def test_tzcnt_poisons_undefined_and_defined_zf_still_branches(self):
        for mod in MODULES:
            # tzcnt ecx, eax; je +0x10 -- ecx=0, ZF=1 defined, taken
            m, nxt, code = run(mod, [0xF3, 0x0F, 0xBC, 0xC8, 0x74, 0x10])
            self.assertEqual(m.regs[1], 0)
            self.assertFalse(m.cf)
            self.assertTrue(m.zf)
            self.assertIsNone(m.sf)
            self.assertEqual(step_at(mod, m, code, nxt), nxt + 2 + 0x10)

    def test_zero_source_sets_defined_cf(self):
        for mod in MODULES:
            # lzcnt ecx, eax with eax=0: ecx=32, CF=1, ZF=0; jb taken
            m, nxt, code = run(mod, [0xF3, 0x0F, 0xBD, 0xC8, 0x72, 0x10], eax=0)
            self.assertEqual(m.regs[1], 32)
            self.assertTrue(m.cf)
            self.assertFalse(m.zf)
            self.assertEqual(step_at(mod, m, code, nxt), nxt + 2 + 0x10)

    def test_pushf_after_lzcnt(self):
        # transport models pushf and must refuse undefined flags;
        # vault has no pushf path at all (0x9c is undecodable), so
        # there is no equivalent guard to diverge.
        m, nxt, code = run(transport, [0xF3, 0x0F, 0xBD, 0xC8, 0x9C])
        with self.assertRaises(transport.Halt):
            step_at(transport, m, code, nxt)
        with self.assertRaises(vault.EvidenceError):
            vault.decode(lambda va, n: (b"\x9c" + b"\x90" * 16)[va - ENTRY:va - ENTRY + n], ENTRY)


if __name__ == "__main__":
    unittest.main()
