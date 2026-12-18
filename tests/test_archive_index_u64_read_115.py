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
    def test_fill_error_target_and_object_are_both_bound(self):
        image = bytearray(pathlib.Path(compare.TARGET).read_bytes())
        compare.target_fill_error(image)
        for off in (0x2698D18 - 0x1000, 0x2698D1B - 0x1000, 0x641CCB0 - 0x2000 + 8,
                    0x641CCB0 - 0x2000 + 16, 0x5C8728):
            image[off] ^= 1
            with self.assertRaises(ValueError):
                compare.target_fill_error(image)
            image[off] ^= 1
        item = (compare.FILL_OBJECT, [compare.FILL_TEXT])
        compare.verify_fill([item])
        for broken in ([], [item, item], [(compare.FILL_OBJECT, [])],
                       [(compare.FILL_OBJECT, [compare.FILL_TEXT + b"!"])]):
            with self.assertRaises(ValueError):
                compare.verify_fill(broken)
        for i in range(24):
            body = bytearray(compare.FILL_OBJECT)
            body[i] ^= 1
            with self.assertRaises(ValueError):
                compare.verify_fill([(body, [compare.FILL_TEXT])])
        for i in range(len(compare.FILL_TEXT)):
            text = bytearray(compare.FILL_TEXT)
            text[i] ^= 1
            with self.assertRaises(ValueError):
                compare.verify_fill([(compare.FILL_OBJECT, [text])])

    def test_fill_error_reference_is_unique_and_pc_relative(self):
        ledger = compare.load_json(compare.RELS)
        ref, = (r for r in ledger if r["offset"] == 505)
        self.assertEqual(compare.fill_symbol(ledger), ref["symbol"])
        for rows in ([], [ref, ref], [dict(ref, offset=506)], [dict(ref, type=4)],
                     [dict(ref, addend=0)], [dict(ref, symbol=ref["symbol"].replace(".4.", ".5."))]):
            with self.assertRaises(ValueError):
                compare.fill_symbol(rows)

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
        fresh = "anon.60cff21d82e79bd6206d95d91a3e5617.4.llvm.N"
        committed = "anon.fe5f697911eb6517dae7a3c418fc3aaa.4.llvm.N"
        self.assertEqual(
            compare.normalized_symbol(fresh),
            compare.normalized_symbol(committed),
        )
        self.assertNotEqual(
            compare.normalized_symbol(fresh),
            compare.normalized_symbol(fresh.replace(".4.", ".5.")),
        )
        self.assertNotEqual(
            compare.normalized_symbol(fresh),
            compare.normalized_symbol(fresh + "x"),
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
