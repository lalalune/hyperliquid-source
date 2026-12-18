#!/usr/bin/env python3
"""Offline controls for the explicitly unmatched #115 u64 archive-index reader."""
import contextlib
import importlib.util
import io
import json
import os
import pathlib
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-009-i3910-archive-index-u64-read"
SPEC = importlib.util.spec_from_file_location("archive_index_u64_compare", PACKET / "compare.py")
compare = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(compare)


class ArchiveIndexU64EvidenceTests(unittest.TestCase):
    def test_static_evidence_reproduces_unmatched_comparison(self):
        with contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(compare.main(["--static"]), 0)
        self.assertIn("UNMATCHED, no registry credit", output.getvalue())
        self.assertIn("normalized diff lines 16", output.getvalue())

    def test_only_compiler_metadata_hashes_are_normalized(self):
        a = "_ZN7rocksdb2db21DBCommon$LT$T$C$D$GT$10get_pinned17h3598506d80a8a343E"
        b = "_ZN7rocksdb2db21DBCommon$LT$T$C$D$GT$10get_pinned17h46a34fa41c336486E"
        self.assertEqual(compare.normalized_symbol(a), compare.normalized_symbol(b))
        self.assertNotEqual(compare.normalized_symbol(a), compare.normalized_symbol(a + "x"))
        self.assertEqual(
            compare.normalized_symbol(".Lanon.0123456789abcdef.9"),
            compare.normalized_symbol(".Lanon.fedcba9876543210.9"),
        )
        self.assertNotEqual(
            compare.normalized_symbol(".Lanon.0123456789abcdef.9"),
            compare.normalized_symbol(".Lanon.0123456789abcdef.10"),
        )

    def test_one_byte_rebuild_corruption_is_rejected(self):
        original = pathlib.Path(compare.BIN).read_bytes()
        damaged = bytearray(original)
        damaged[len(damaged) // 2] ^= 1
        with tempfile.TemporaryDirectory() as directory:
            replacement = pathlib.Path(directory) / "damaged.bin"
            replacement.write_bytes(damaged)
            old_bin = compare.BIN
            compare.BIN = str(replacement)
            try:
                with contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(compare.main(["--static"]), 1)
            finally:
                compare.BIN = old_bin

    def test_record_cannot_claim_equality_or_registry_credit(self):
        record = json.loads((PACKET / "comparison.json").read_text())
        self.assertEqual(record["status"], "unmatched")
        self.assertNotEqual(record["target_bytes"], record["rebuilt_bytes"])
        self.assertNotEqual(record["target_body_sha256"], record["rebuilt_sha256"])
        self.assertEqual(record["diff_lines"], 16)
        self.assertEqual(record["sibling"]["unbound_destinations"], ["0x1a17fb0"])


if __name__ == "__main__":
    unittest.main()
