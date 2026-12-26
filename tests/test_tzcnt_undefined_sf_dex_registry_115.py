#!/usr/bin/env python3
"""TZCNT undefined SF in two dex-registry #115 interpreters.

TZCNT defines only CF (source was zero) and ZF (count was zero);
SF, OF and PF are undefined. dex_registry_entry_stages_115 and
dex_registry_stage_writers_115 already poisoned OF/PF to None but
left SF as the sign bit of the count, so a following js/jns (or a
signed condition) evaluated a fabricated flag instead of refusing
like jo/jp already did.
"""
import pathlib
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))

import dex_registry_entry_stages_115 as entry_stages  # noqa: E402
import dex_registry_stage_writers_115 as stage_writers  # noqa: E402

ENTRY = 0x1000
MODULES = (entry_stages, stage_writers)


class _Image:
    def __init__(self, code):
        self.code = code
        self.cache = {}
        self.reloc = {}

    def read(self, va, n):
        return (self.code + b"\x90" * 32)[va - ENTRY:va - ENTRY + n]


def run(mod, code, eax=1):
    m = mod.Machine(_Image(bytes(code)), {ENTRY}, {}, {}, set())
    m.regs[0] = eax
    m.sf = m.of = m.pf = True  # stale flags from an earlier compare
    m.run(ENTRY)
    return m


class TzcntUndefinedSfTests(unittest.TestCase):
    def test_tzcnt_poisons_sf_and_js_refuses(self):
        for mod in MODULES:
            # tzcnt ecx, eax; js +0; ret -- ecx=0, CF=0, ZF=1 defined
            code = [0xF3, 0x0F, 0xBC, 0xC8, 0x78, 0x00, 0xC3]
            with self.assertRaises(mod.Reject):
                run(mod, code)

    def test_defined_cf_zf_still_work(self):
        for mod in MODULES:
            # tzcnt ecx, eax; ret -- ecx=0, CF=0, ZF=1, SF/OF/PF undefined
            m = run(mod, [0xF3, 0x0F, 0xBC, 0xC8, 0xC3])
            self.assertEqual(m.regs[1], 0)
            self.assertFalse(m.cf)
            self.assertTrue(m.zf)
            self.assertIsNone(m.sf)
            self.assertIsNone(m.of)
            self.assertIsNone(m.pf)
            # tzcnt ecx, eax with eax=0: ecx=32, CF=1, ZF=0; jb +1 skips
            # the first ret and returns from the second.
            m = run(mod, [0xF3, 0x0F, 0xBC, 0xC8, 0x72, 0x01, 0xC3, 0xC3],
                    eax=0)
            self.assertEqual(m.regs[1], 32)
            self.assertTrue(m.cf)
            self.assertFalse(m.zf)
            self.assertIsNone(m.sf)


if __name__ == "__main__":
    unittest.main()
