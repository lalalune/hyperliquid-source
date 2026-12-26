#!/usr/bin/env python3
"""BT/BTS/BTR/BTC undefined flags in two #115 emulators.

The bit-test family defines only CF; OF/SF/ZF/PF are undefined.
send_to_evm_data_json_115 and vault_move_115 set only CF, so a
following je/js/jp read whatever stale boolean an earlier
instruction left behind instead of failing like an undefined OF.
"""
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import send_to_evm_data_json_115 as send  # noqa: E402
import vault_move_115 as vault  # noqa: E402

ENTRY = 0x1000
MODULES = (send, vault)


def machine(mod, raw):
    code = bytes(raw) + b"\x90" * 16

    class Image:
        def code(self, va, n):
            return code[va - ENTRY:va - ENTRY + n]

    m = mod.Machine(Image())
    m.regs[0] = 0b10  # eax: bit 1 set
    m.regs[1] = 1     # ecx: bit index
    m.zf = m.sf = m.pf = True  # stale flags from an earlier compare
    return m


class BtUndefinedFlagsTests(unittest.TestCase):
    def test_bt_poisons_undefined_flags_and_je_refuses(self):
        for mod in MODULES:
            m = machine(mod, [0x0F, 0xA3, 0xC8, 0x74, 0x00])  # bt eax,ecx; je +0
            self.assertEqual(m.step(ENTRY), ENTRY + 3)
            self.assertTrue(m.cf)
            self.assertIsNone(m.zf)
            self.assertIsNone(m.sf)
            self.assertIsNone(m.pf)
            self.assertIsNone(m.of)
            with self.assertRaises(mod.ToolError):
                m.step(ENTRY + 3)

    def test_bts_still_sets_bit_and_cf(self):
        for mod in MODULES:
            m = machine(mod, [0x0F, 0xAB, 0xC8])  # bts eax,ecx
            m.regs[0] = 0
            m.step(ENTRY)
            self.assertEqual(m.regs[0], 0b10)
            self.assertFalse(m.cf)  # CF is the bit before it was set
            self.assertIsNone(m.zf)

    def test_defined_zf_still_branches(self):
        for mod in MODULES:
            # cmp eax,eax; je +0  -- ZF defined by cmp, branch taken
            m = machine(mod, [0x39, 0xC0, 0x74, 0x00])
            m.step(ENTRY)
            self.assertTrue(m.zf)
            self.assertEqual(m.step(ENTRY + 2), ENTRY + 4)


if __name__ == "__main__":
    unittest.main()
