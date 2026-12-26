#!/usr/bin/env python3
"""RELATIVE function-pointer slots outside .got must not count as GOT slots."""
import importlib.util
import struct
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "exchange_got", ROOT / "research/work-items/RE-010-i3919-exchange-rodata-got-placements/rebuild.py")
MOD = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MOD)


def blob_and_secs():
    # .rela.dyn at file 0, .dynsym at 0x200, .dynstr at 0x300, .got VA 0x6000.
    blob = bytearray(0x400)
    dynstr = b"\0memcmp\0"
    blob[0x300:0x300 + len(dynstr)] = dynstr
    struct.pack_into("<I", blob, 0x200 + 24, 1)  # dynsym[1].st_name = "memcmp"
    entries = [
        (0x6000, 8, MOD.UDIVTI3_VA),    # GOT slot for __udivti3
        (0x5000, 8, MOD.UDIVTI3_VA),    # vtable/.data.rel.ro slot, same callee
        (0x6008, 8, MOD.REPORT_VA),     # GOT slot for reporter
        (0x4000, 8, MOD.REPORT_VA),     # .init_array slot, same callee
        (0x6010, (1 << 32) | 6, 0),     # GLOB_DAT memcmp
    ]
    for i, (off, info, add) in enumerate(entries):
        struct.pack_into("<QQq", blob, i * 24, off, info, add)
    secs = {
        ".rela.dyn": {"offset": 0, "size": len(entries) * 24, "address": 0x1000},
        ".dynsym": {"offset": 0x200, "size": 48, "address": 0x2000},
        ".dynstr": {"offset": 0x300, "size": len(dynstr), "address": 0x3000},
        ".got": {"offset": 0x380, "size": 0x100, "address": 0x6000},
    }
    return bytes(blob), secs


class GotSlotSection(unittest.TestCase):
    def test_non_got_relative_slots_ignored(self):
        blob, secs = blob_and_secs()
        slots = MOD.parse_rela_dyn_unique_slots(blob, secs)
        self.assertEqual(slots["__udivti3"]["slot_va"], 0x6000)
        self.assertEqual(slots["report"]["slot_va"], 0x6008)
        self.assertEqual(slots["memcmp"]["slot_va"], 0x6010)


if __name__ == "__main__":
    unittest.main()
