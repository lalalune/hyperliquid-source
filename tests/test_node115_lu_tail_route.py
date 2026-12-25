#!/usr/bin/env python3
"""Unit tests for the RE-001-node115-lu-tail-route packet.

Regeneration, tamper control, strict counts, key bytes, FDE boundaries,
.rela.dyn GOT absence, census spot checks, and MANIFEST coverage.
Importing this test mutates neither os.environ nor sys.path: the
verifier is loaded by exact path.
Run: python3 tests/test_node115_lu_tail_route.py
"""

import hashlib
import importlib.util
import os
import unittest
from pathlib import Path

REPO = Path(os.path.abspath(__file__)).parents[1]
PACKET = REPO / "research" / "work-items" / "RE-001-node115-lu-tail-route"
BIN = REPO / "artifacts" / "node" / "115" / "hl-node"

_spec = importlib.util.spec_from_file_location(
    "node115_lu_tail_route",
    REPO / "tools" / "node115_lu_tail_route.py")
V = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(V)

EXCERPTS = V.EXCERPTS


class TestTailRoute(unittest.TestCase):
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
        raw = V._read_va_from(self.data, 0x635F4E0, 0x635F50B - 0x635F4E0)
        bad = bytearray(raw)
        bad[0] ^= 0xFF
        claimed = V._hex_bytes(
            V._read_file(PACKET / "tail_lookup.hex", "hex exhibit"),
            "tail_lookup.hex")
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
            (0x635F4B0, "41574156"),
            (0x635F4E0, "8b8650340100"),
            (0x635F506, "e8a5220900"),
            (0x635F526, "e865a20000"),
            (0x635F570, "0fb6bbac000000"),
            (0x635F610, "4881bbb800000000040000"),
            (0x635F681, "e86aa00400"),
            (0x635FC19, "e892f8ffff"),
            (0x6361129, "e882e3ffff"),
            (0x6360695, "e916eeffff"),
        ]
        for va, want in checks:
            got = V._read_va_from(self.data, va, len(want) // 2)
            self.assertEqual(got.hex(), want, hex(va))

    def test_fde_boundaries(self):
        # Tail route lacks endbr64 (push prologue); its end is an
        # instruction boundary right before the next FDE's start.
        # Bounds are now also read exactly from .eh_frame (tail,
        # inner and gate FDEs).
        self.assertEqual(
            V._read_va_from(self.data, 0x635F4B0, 4).hex(), "41574156")
        self.assertEqual(
            V._read_va_from(self.data, 0x635F697 - 1, 1).hex(), "00")
        V.check_fde(self.data)

    def test_rela_dyn_got_absent(self):
        # .rela.dyn RELATIVE addends must not equal the tail-route
        # census target, read through the validated reader.
        targets = {0x635F4B0}
        for _off, info, addend in V._rela_entries(self.data):
            if (info & 0xFFFFFFFF) == 8:
                self.assertNotIn(addend, targets)

    def test_census_spot(self):
        # Spot-check the census anchors: inner call, third-caller
        # call, and the gate tail jump.
        for va, want in [(0x635FC19, "e892f8ffff"),
                         (0x6361129, "e882e3ffff"),
                         (0x6360695, "e916eeffff"),
                         (0x6360F93, "48894c2418"),
                         (0x6361050, "4c89442418")]:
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
