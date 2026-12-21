#!/usr/bin/env python3
"""Unit tests for RE-001-node115-lu-miss (packet #215).

Stdlib unittest only (pytest is not installed in this environment).
Regenerates excerpts from node #115, checks strict counts, key bytes,
FDE bounds, census spot sites, MANIFEST coverage, and a tamper control.
Importing this test mutates neither os.environ nor sys.path: the
verifier is loaded by exact path.
"""

import hashlib
import importlib.util
import os
import struct
import unittest
from pathlib import Path

REPO = Path(os.path.abspath(__file__)).parents[1]
BIN = REPO / "artifacts" / "node" / "115" / "hl-node"
PACKET = REPO / "research" / "work-items" / "RE-001-node115-lu-miss"

_spec = importlib.util.spec_from_file_location(
    "node115_lu_miss", REPO / "tools" / "node115_lu_miss.py")
V = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(V)

EXPECT_SHA = V.EXPECT_SHA
EXPECT_SIZE = V.EXPECT_SIZE


class TestRegenerate(unittest.TestCase):
    def test_binary_sha_and_size(self):
        data = V._read_file(BIN, "binary")
        self.assertEqual(hashlib.sha256(data).hexdigest(), EXPECT_SHA)
        self.assertEqual(len(data), EXPECT_SIZE)

    def test_excerpts_regenerate(self):
        for name, start, stop, strict in V.EXCERPTS:
            raw = V.read_va(start, stop - start)
            claimed = V._hex_bytes(
                V._read_file(PACKET / (name + ".hex"), "hex exhibit"),
                name + ".hex")
            self.assertEqual(raw, claimed, name)
            lines, got = V.objdump_lines(start, stop)
            stored = V._decode_text(
                V._read_file(PACKET / (name + ".objdump.txt"),
                             "objdump exhibit"),
                "objdump exhibit").splitlines()
            self.assertEqual(lines, stored, name)
            self.assertEqual(got, strict, name)

    def test_exhibit_totals(self):
        total_b = sum(stop - start for _, start, stop, _ in V.EXCERPTS)
        total_s = sum(s for *_, s in V.EXCERPTS)
        self.assertEqual(total_b, 246)
        self.assertEqual(total_s, 62)
        rec = V._validate_records(V._read_records(
            V._read_file(PACKET / "records.json", "records.json")))
        self.assertEqual(rec["exhibit_bytes"], 246)
        self.assertEqual(rec["exhibit_strict"], 62)


class TestTamper(unittest.TestCase):
    def test_flipped_byte_rejected(self):
        name, start, stop, _ = V.EXCERPTS[0]
        raw = bytearray(V.read_va(start, stop - start))
        raw[0] ^= 0xFF
        claimed = V._hex_bytes(
            V._read_file(PACKET / (name + ".hex"), "hex exhibit"),
            name + ".hex")
        self.assertNotEqual(bytes(raw), claimed)


class TestKeyBytesAndCalls(unittest.TestCase):
    def test_key_bytes(self):
        for va, hx in V.KEY_BYTES:
            self.assertEqual(V.read_va(va, len(hx) // 2).hex(), hx,
                             hex(va))

    def test_key_calls(self):
        for site, target in V.KEY_CALLS:
            raw = V.read_va(site, 5)
            self.assertEqual(raw[0], 0xE8, hex(site))
            got = site + 5 + struct.unpack("<i", raw[1:5])[0]
            self.assertEqual(got, target, hex(site))


class TestFdeAndCensus(unittest.TestCase):
    def test_fde_bounds(self):
        V.check_fde()

    def test_census_spot(self):
        # Worker site + one site per mode, confirmed as E8 -> handler.
        for site in (0x63AE239, 0x63ADE8D, 0x63AE627):
            raw = V.read_va(site, 5)
            self.assertEqual(raw[0], 0xE8, hex(site))
            got = site + 5 + struct.unpack("<i", raw[1:5])[0]
            self.assertEqual(got, 0x63D9700, hex(site))
        rec = V._validate_records(V._read_records(
            V._read_file(PACKET / "records.json", "records.json")))
        self.assertEqual(len(rec["census_e8_sites"]), 168)
        self.assertEqual(rec["census"]["handler_e8"], 168)
        self.assertEqual(rec["census"]["handler_e9"], 0)
        self.assertEqual(rec["census"]["handler_lea"], 0)
        self.assertEqual(rec["census"]["handler_got"], 0)


class TestManifest(unittest.TestCase):
    def test_manifest_coverage(self):
        entries = V._manifest_entries(V._decode_text(
            V._read_file(PACKET / "MANIFEST.sha256", "MANIFEST.sha256"),
            "MANIFEST.sha256"))
        self.assertEqual(len(entries), 16)
        listed = [name for _digest, name in entries]
        self.assertEqual(listed, V.MANIFEST_NAMES)
        self.assertIn("README.md", listed)
        self.assertIn("EVIDENCE.md", listed)
        self.assertIn("records.json", listed)
        self.assertIn("../../../tools/node115_lu_miss.py", listed)
        self.assertIn("../../../tests/test_node115_lu_miss.py", listed)
        self.assertIn(
            "../../../tests/test_node115_lu_miss_identity.py", listed)
        V.check_manifest()


class FailExactTests(unittest.TestCase):
    def test_fail_exact_str_message(self):
        for message in (123, None, b"x", ["x"]):
            with self.assertRaisesRegex(ValueError, "exact str message"):
                V.fail(message)
        with self.assertRaises(SystemExit):
            V.fail("checked fact")


if __name__ == "__main__":
    unittest.main()
