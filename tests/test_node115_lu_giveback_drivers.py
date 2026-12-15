#!/usr/bin/env python3
"""Unit tests for the node115 lu give-back drivers packet.

Regeneration comparison + tamper control. objdump's header embeds the
invoked path, so comparisons strip the header lines (as in #224).
"""
import json
import copy
import os
import re
import struct
import subprocess
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
PACKET = os.path.join(ROOT, "research/work-items/RE-001-node115-lu-giveback-drivers")
BIN = os.path.join(ROOT, "artifacts/node/115/hl-node")
sys.path.insert(0, os.path.join(ROOT, "tools"))
import node115_lu_giveback_drivers as V  # noqa: E402


def text_off(va):
    data = open(BIN, "rb").read()
    secs = V.elf_sections(data)
    return V.va_to_off(secs[".text"], va)


class TestPacket(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rec = json.load(open(os.path.join(PACKET, "records.json")))
        cls.data = open(BIN, "rb").read()
        cls.secs = V.elf_sections(cls.data)

    def test_verifier_passes(self):
        self.assertEqual(V.main(), 0)

    def test_reused_context_pin_and_accounting(self):
        with open(os.path.join(PACKET, "review-scope.json")) as source:
            scope = json.load(source)
        self.assertEqual(V.reused_context(self.rec, scope), (0x63b81b0, 0x63b8517))
        self.assertEqual(scope["new_exhibit_bytes"], 115)
        self.assertEqual(scope["reused_exhibit_bytes"], 92)

    def test_reused_context_rejects_other_ranges_and_targets(self):
        with open(os.path.join(PACKET, "review-scope.json")) as source:
            original = json.load(source)
        mutations = [lambda s: s.update(target_sha256="0" * 64),
                     lambda s: s["reused_fdes"]["D"].update(range=["0x63b7900", "0x63b8517"]),
                     lambda s: s["reused_fdes"]["D"].update(prior_record_sha256="0" * 64),
                     lambda s: s.update(new_exhibit_bytes=207)]
        for mutate in mutations:
            scope = copy.deepcopy(original)
            mutate(scope)
            with self.assertRaises(ValueError):
                V.reused_context(self.rec, scope)

    def test_reused_context_requires_matching_prior(self):
        from unittest.mock import patch, mock_open
        with open(os.path.join(PACKET, "review-scope.json")) as source:
            scope = json.load(source)
        with patch("builtins.open", mock_open(read_data=b"changed prior")):
            with self.assertRaisesRegex(ValueError, "prior digest"):
                V.reused_context(self.rec, scope)

    def test_record_intervals_include_string_and_nested_shapes(self):
        intervals = V.record_intervals({"exhibits": [{"range": "0x100..0x120"}],
                                       "function": {"range": ["0x200", "0x220"]},
                                       "cited": {"fde": [768, 800]}})
        self.assertEqual(intervals, {(0x100, 0x120), (0x200, 0x220), (768, 800)})

    def test_search_extent_is_not_a_claimed_function_range(self):
        bounds = "0x5c00000..0x6400000 (RocksDB .text)"
        record = {"displacement_census": {"range": bounds},
                  "function": {"range": [0x63b7900, 0x63b7ee6]},
                  "cited": {"fde": [0x63b7ef0, 0x63b8157]}}
        self.assertEqual(V.record_intervals(record),
                         {(0x63b7900, 0x63b7ee6), (0x63b7ef0, 0x63b8157)})
        # The same broad bounds remain visible when recorded as a function.
        self.assertEqual(V.record_intervals({"function": {"range": bounds}}),
                         {(0x5c00000, 0x6400000)})

    def test_exhibit_bytes_match_binary(self):
        for name, e in self.rec["exhibits"].items():
            lo, hi = int(e["range"][0], 16), int(e["range"][1], 16)
            raw = self.data[text_off(lo):text_off(hi)]
            hexlines = "".join(open(os.path.join(PACKET, name + ".hex")).read().split())
            self.assertEqual(bytes.fromhex(hexlines), raw, name)
            self.assertEqual(len(raw), e["bytes"], name)

    def test_exhibit_objdump_regeneration(self):
        for name, e in self.rec["exhibits"].items():
            lo, hi = int(e["range"][0], 16), int(e["range"][1], 16)
            regen = V.objdump_range(lo, hi)
            stored = [l for l in open(
                os.path.join(PACKET, name + ".objdump.txt")).read().splitlines()
                if l.strip()]
            self.assertEqual(regen, stored, name)

    def test_strict_counts(self):
        total = 0
        for name, e in self.rec["exhibits"].items():
            lo, hi = int(e["range"][0], 16), int(e["range"][1], 16)
            n = len(V.strict_lines(V.objdump_range(lo, hi)))
            self.assertEqual(n, e["strict"], name)
            total += n
        self.assertEqual(total, self.rec["exhibits_total_strict"])
        self.assertEqual(sum(e["bytes"] for e in self.rec["exhibits"].values()),
                         self.rec["exhibits_total_bytes"])

    def test_giveback_call_rel32(self):
        for site in self.rec["census"]["e8_to_giveback"]:
            s = int(site, 16)
            o = text_off(s)
            rel = struct.unpack("<i", self.data[o + 1:o + 5])[0]
            self.assertEqual(self.data[o], 0xE8, site)
            self.assertEqual(s + 5 + rel, 0x63D8E70, site)

    def test_tamper_control(self):
        # Flipping one exhibit byte must break the byte-equality check.
        e = self.rec["exhibits"]["gbD_site"]
        lo = int(e["range"][0], 16)
        raw = bytearray(self.data[text_off(lo):text_off(lo) + e["bytes"]])
        hexlines = "".join(open(
            os.path.join(PACKET, "gbD_site.hex")).read().split())
        self.assertEqual(bytes.fromhex(hexlines), bytes(raw))
        raw[0] ^= 0xFF
        self.assertNotEqual(bytes.fromhex(hexlines), bytes(raw))

    def test_fde_bounds_via_eh_frame(self):
        fdes = V.eh_frame_fdes(self.data, self.secs[".eh_frame"])
        for name, r in self.rec["fdes"].items():
            lo, hi = int(r["range"][0], 16), int(r["range"][1], 16)
            self.assertEqual(fdes.get(lo), hi - lo, name)
            self.assertEqual(r["bytes"], hi - lo, name)

    def test_no_012_store(self):
        for name, r in self.rec["fdes"].items():
            lo, hi = int(r["range"][0], 16), int(r["range"][1], 16)
            for line in V.objdump_range(lo, hi):
                self.assertNotRegex(line, r"0x12\(", (name, line))

    def test_flag_store_bytes(self):
        cases = {0x63B7B06: "66896b13", 0x63B8364: "410f954613",
                 0x63B89FB: "410f954613", 0x63B80B3: "6644894d13"}
        for site, hx in cases.items():
            got = self.data[text_off(site):text_off(site) + len(bytes.fromhex(hx))]
            self.assertEqual(got, bytes.fromhex(hx), hex(site))

    def test_manifest_hashes(self):
        import hashlib
        for line in open(os.path.join(PACKET, "MANIFEST.sha256")).read().splitlines():
            if not line.strip():
                continue
            digest, rel = line.split(None, 1)
            p = os.path.normpath(os.path.join(PACKET, rel.strip()))
            self.assertTrue(os.path.isfile(p), rel)
            self.assertEqual(hashlib.sha256(open(p, "rb").read()).hexdigest(),
                             digest, rel)



class Node115LuGivebackDriversExactShapeTests(unittest.TestCase):
    def test_inexact_inputs_refused(self):
        import importlib.util
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        spec = importlib.util.spec_from_file_location(
            'tool_exact', os.path.join(root, 'tools', 'node115_lu_giveback_drivers.py'))
        tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(tool)
        with self.assertRaises(ValueError):
            tool.check('x', 'false')
        with self.assertRaises(ValueError):
            tool.record_intervals(123)
        with self.assertRaises(ValueError):
            tool.va_to_off((0, 0, 0, 0, 0, 0), True)
        with self.assertRaises(ValueError):
            tool.parse_insns(' 1000:\taa\tmov')
        with self.assertRaises(ValueError):
            tool.strict_lines(' 1000:\taa\tmov')
        with self.assertRaises(ValueError):
            tool.eh_frame_fdes('x', (0, 0, 0, 0, 0, 0))
        with self.assertRaises(ValueError):
            tool.reused_context(123, {})
        tool.check('x', True)
        self.assertEqual(tool.va_to_off((0, 0, 0x1000, 0, 0, 0), 0x2000), 0x1000)
        self.assertEqual(tool.record_intervals({'range': [16, 32]}), {(16, 32)})
        self.assertEqual(tool.parse_insns([' 1000:\taa\tmov']), [(4096, 'mov', '')])
        self.assertEqual(len(tool.strict_lines([' 1000:\taa\tmov'])), 1)
        tool._exact_tables()


if __name__ == "__main__":
    unittest.main()
