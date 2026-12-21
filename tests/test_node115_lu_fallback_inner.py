#!/usr/bin/env python3
"""Unit tests for the RE-001-node115-lu-fallback-inner packet.

Regeneration, tamper control, strict counts, key bytes, FDE boundaries,
.rela.dyn GOT absence, census spot checks, and MANIFEST coverage.
Importing this test mutates neither os.environ nor sys.path: the
verifier is loaded by exact path.
Run: python3 tests/test_node115_lu_fallback_inner.py
"""

import hashlib
import importlib.util
import os
import unittest
from pathlib import Path

REPO = Path(os.path.abspath(__file__)).parents[1]
PACKET = REPO / "research" / "work-items" / "RE-001-node115-lu-fallback-inner"
BIN = REPO / "artifacts" / "node" / "115" / "hl-node"

_spec = importlib.util.spec_from_file_location(
    "node115_lu_fallback_inner",
    REPO / "tools" / "node115_lu_fallback_inner.py")
V = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(V)

EXCERPTS = V.EXCERPTS


class TestFallbackInner(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = V._read_file(BIN, "binary")

    def test_regenerate(self):
        for name, start, end, _strict in EXCERPTS:
            raw = V._read_va_from(self.data, start, end - start)
            claimed = V._hex_bytes(
                V._read_file(PACKET / (name + ".hex"), "hex exhibit"),
                name + ".hex")
            self.assertEqual(claimed, raw, name)

    def test_tamper_control(self):
        raw = V._read_va_from(self.data, 0x635FB50, 0x635FB90 - 0x635FB50)
        bad = bytearray(raw)
        bad[0] ^= 0xFF
        claimed = V._hex_bytes(
            V._read_file(PACKET / "inner_head.hex", "hex exhibit"),
            "inner_head.hex")
        self.assertNotEqual(bytes(bad), claimed)

    def test_strict_counts(self):
        for name, start, end, want in EXCERPTS:
            self.assertEqual(
                V.strict_count(PACKET / (name + ".objdump.txt")),
                want, name)
            _lines, got = V.objdump_lines(start, end)
            self.assertEqual(got, want, name)

    def test_key_bytes(self):
        checks = [
            (0x635FB6D, "807c245000"),
            (0x635FBD8, "e8c31d0600"),
            (0x635FC71, "e8ba1c0600"),
            (0x6360650, "48f736"),
            (0x6360695, "e916eeffff"),
            (0x63606BE, "e88df4ffff"),
        ]
        for va, want in checks:
            got = V._read_va_from(self.data, va, len(want) // 2)
            self.assertEqual(got.hex(), want, hex(va))

    def test_fde_boundaries(self):
        # FDE starts: inner and tail-route lack endbr64 (push
        # prologues); fallback starts with endbr64.  Bounds are now
        # also read exactly from .eh_frame.
        self.assertEqual(
            V._read_va_from(self.data, 0x635FB50, 2).hex(), "4157")
        self.assertEqual(
            V._read_va_from(self.data, 0x6360610, 4).hex(), "f30f1efa")
        self.assertEqual(
            V._read_va_from(self.data, 0x635F4B0, 4).hex(), "41574156")
        V.check_fde(self.data)

    def test_rela_dyn_got_absent(self):
        # .rela.dyn RELATIVE addends must not equal any of the five
        # census targets, read through the validated reader.
        targets = {0x635FB50, 0x6360610, 0x635F4B0, 0x63C19A0,
                   0x63C1930}
        for _off, info, addend in V._rela_entries(self.data):
            if (info & 0xFFFFFFFF) == 8:
                self.assertNotIn(addend, targets)

    def test_census_spot(self):
        # Spot-check the census anchors: fallback cold-path call,
        # inner callers' stack-arg pushes, and the tail-route E9.
        for va, want in [(0x63606BE, "e88df4ffff"),
                         (0x6361244, "6a00"),
                         (0x6360FF1, "4152"),
                         (0x6360695, "e916eeffff")]:
            got = V._read_va_from(self.data, va, len(want) // 2)
            self.assertEqual(got.hex(), want, hex(va))

    def test_manifest_coverage(self):
        entries = V._manifest_entries(V._decode_text(
            V._read_file(PACKET / "MANIFEST.sha256", "MANIFEST.sha256"),
            "MANIFEST.sha256"))
        self.assertEqual([name for _d, name in entries],
                         V.MANIFEST_NAMES)
        self.assertEqual(len(entries), 16)
        for want, path in entries:
            full = Path(os.path.normpath(PACKET / path))
            got = hashlib.sha256(
                V._read_file(full, "MANIFEST entry")).hexdigest()
            self.assertEqual(got, want, path)


if __name__ == "__main__":
    unittest.main()
