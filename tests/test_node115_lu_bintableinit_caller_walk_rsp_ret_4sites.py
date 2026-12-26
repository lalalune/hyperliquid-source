#!/usr/bin/env python3
"""Regression tests for tools/node115_lu_bintableinit_caller_walk_rsp_ret_4sites.py section identity, continuation
bytes, and half-claimed collect ranges."""
import importlib.util
import os
import struct
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_spec = importlib.util.spec_from_file_location(
    "node115_lu_bintableinit_caller_walk_rsp_ret_4sites", os.path.join(ROOT, "tools", "node115_lu_bintableinit_caller_walk_rsp_ret_4sites.py"))
mod = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(mod)


def elf(sections):
    """Minimal ELF64 image; sections are
    (name, type, flags, addr, offset, size, link, info, align, entsize)."""
    names = b"\x00"
    offsets = {}
    for sec in sections + [(".shstrtab",)]:
        offsets[sec[0]] = len(names)
        names += sec[0].encode() + b"\x00"
    shstr_off = 64
    shoff = (shstr_off + len(names) + 7) & ~7
    all_secs = [("", 0, 0, 0, 0, 0, 0, 0, 0, 0)] + list(sections) + [
        (".shstrtab", 3, 0, 0, shstr_off, len(names), 0, 0, 1, 0)]
    data = bytearray(max(shoff + 64 * len(all_secs), 0x2100))
    data[shstr_off:shstr_off + len(names)] = names
    for i, sec in enumerate(all_secs):
        struct.pack_into("<IIQQQQIIQQ", data, shoff + 64 * i,
                         offsets.get(sec[0], 0), *sec[1:])
    data[:4] = b"\x7fELF"
    data[4], data[5], data[6] = 2, 1, 1
    struct.pack_into("<Q", data, 0x28, shoff)
    struct.pack_into("<HHH", data, 0x3A, 64, len(all_secs),
                     len(all_secs) - 1)
    return bytes(data)


GOOD = [(".text", 1, 6, 0x1000, 0x1000, 16, 0, 0, 16, 0),
        (".rela.dyn", 4, 3, 0x2000, 0x1010, 48, 0, 0, 8, 24),
        (".eh_frame", 1, 2, 0x3000, 0x1050, 32, 0, 0, 8, 0)]


class SectionIdentityTest(unittest.TestCase):
    def test_good_sections_parse(self):
        secs = mod.parse_sections(elf(GOOD))
        self.assertEqual(secs[".rela.dyn"], (0x2000, 0x1010, 48, 24))

    def test_nobits_rela_dyn_rejected(self):
        # SHT_NOBITS occupies no file bytes; main slices the image
        # at sh_offset for the .rela.dyn census, so accepting it by
        # name alone censuses unrelated bytes.
        bad = [GOOD[0], (".rela.dyn", 8, 3, 0x2000, 0x1010, 48,
                         0, 0, 8, 24), GOOD[2]]
        with self.assertRaises(ValueError):
            mod.parse_sections(elf(bad))

    def test_null_text_and_nobits_eh_frame_rejected(self):
        for bad in ([(".text", 0, 6, 0x1000, 0x1000, 16, 0, 0, 16, 0)]
                    + GOOD[1:],
                    GOOD[:2] + [(".eh_frame", 8, 2, 0x3000, 0x1050, 32,
                                 0, 0, 8, 0)]):
            with self.assertRaises(ValueError):
                mod.parse_sections(elf(bad))

    def test_non_power_of_two_addralign_rejected(self):
        bad = [(".text", 1, 6, 0x1000, 0x1000, 16, 0, 0, 3, 0)] + GOOD[1:]
        with self.assertRaises(ValueError):
            mod.parse_sections(elf(bad))

    def test_wrong_rela_entsize_rejected(self):
        bad = [GOOD[0], (".rela.dyn", 4, 3, 0x2000, 0x1010, 48,
                         0, 0, 8, 7), GOOD[2]]
        with self.assertRaises(ValueError):
            mod.parse_sections(elf(bad))


class ContinuationTest(unittest.TestCase):
    def test_continuation_bytes_merged_into_tuple(self):
        lines = [" 1000:\t48 8b 04 25 00 00 00 \tmov    0x0,%rax",
                 " 1007:\t00 00 00 "]
        self.assertEqual(
            mod._strict_tuples(lines),
            [("1000", "48 8b 04 25 00 00 00 00 00 00", "mov",
              "0x0,%rax")])

    def test_instruction_over_15_bytes_rejected(self):
        lines = [" 1000:\t" + " ".join(["90"] * 15) + " \tnop",
                 " 100f:\t90 90 "]
        with self.assertRaises(ValueError):
            mod._strict_tuples(lines)


class CollectTest(unittest.TestCase):
    def test_half_claimed_range_counted_skipped(self):
        out, skipped = [], [0]
        mod.collect({"exhibits": [{"start": "0x1000"},
                                  {"end": "0x1010"},
                                  {"range": "0x1000..0x1010"}]},
                    out, skipped)
        self.assertEqual(out, [(0x1000, 0x1010)])
        self.assertEqual(skipped, [2])


if __name__ == "__main__":
    unittest.main()
