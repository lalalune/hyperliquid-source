#!/usr/bin/env python3
"""Focused controls for checkout-path-independent lower SubAccount candidate snapshots."""
import copy
import json
from pathlib import Path
import re
import runpy
import sys
import types
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-i3925-lower-subaccount-address-ser"
# The canonical snapshot helper does not use the decoder. Stub only the import so
# this focused unit test also runs on hosts without the static-analysis dependency.
with patch.dict(sys.modules, {"capstone": types.ModuleType("capstone")}):
    NS = runpy.run_path(str(PACKET / "verify.py"), run_name="lower_subaccount_snapshot_test")
canonical_candidates = NS["canonical_candidates"]
HASH = re.compile(r"17h[0-9a-f]{16}E$")


def rehash(symbol, value):
    changed = HASH.sub(f"17h{value:016x}E", symbol)
    assert changed != symbol
    return changed


class CanonicalCandidateSnapshotTest(unittest.TestCase):
    def setUp(self):
        self.rows = json.loads((PACKET / "candidates.json").read_text())
        self.expected = canonical_candidates(self.rows)

    def path_variant(self, salt, ordering):
        rows = copy.deepcopy(self.rows)
        for i, row in enumerate(rows):
            row["symbol"] = rehash(row["symbol"], salt + i)
            for j, relocation in enumerate(row["relocations"]):
                relocation["symbol"] = rehash(relocation["symbol"], salt + 0x100 * (i + 1) + j)
        return [rows[i] for i in ordering]

    def test_two_checkout_path_hash_sets_and_orderings_match(self):
        original = copy.deepcopy(self.rows)
        first = self.path_variant(0x1000, [3, 2, 1, 0])
        second = self.path_variant(0x2000, [1, 2, 3, 0])
        self.assertNotEqual(first, self.rows)
        self.assertNotEqual(second, first)
        self.assertEqual(canonical_candidates(first), self.expected)
        self.assertEqual(canonical_candidates(second), self.expected)
        self.assertEqual(self.rows, original, "canonicalization mutated raw candidate records")

    def test_real_candidate_and_relocation_corruption_is_rejected(self):
        def body_hash(rows):
            row = rows[0]
            row["sha256"] = ("0" if row["sha256"][0] != "0" else "1") + row["sha256"][1:]

        def body_length(rows):
            rows[0]["length"] += 1

        def candidate_base_name(rows):
            rows[0]["symbol"] = rows[0]["symbol"].replace("SubAccount", "CorruptAccount")

        def relocation_offset(rows):
            rows[0]["relocations"][0]["offset"] += 4

        def relocation_kind(rows):
            rows[0]["relocations"][0]["kind"] = 2

        def relocation_width(rows):
            rows[0]["relocations"][0]["width"] = 8

        def relocation_addend(rows):
            rows[0]["relocations"][0]["addend"] = -3

        def relocation_destination_base(rows):
            symbol = rows[0]["relocations"][0]["symbol"]
            rows[0]["relocations"][0]["symbol"] = symbol.replace("write_str", "write_int")

        def relocation_rodata(rows):
            rows[0]["relocations"][0]["rodata_bytes"] = "00"

        def relocation_order(rows):
            rows[0]["relocations"][:2] = reversed(rows[0]["relocations"][:2])

        def duplicate_candidate(rows):
            rows.append(copy.deepcopy(rows[0]))

        controls = [body_hash, body_length, candidate_base_name, relocation_offset,
                    relocation_kind, relocation_width, relocation_addend,
                    relocation_destination_base, relocation_rodata, relocation_order,
                    duplicate_candidate]
        for control in controls:
            with self.subTest(control=control.__name__):
                corrupted = self.path_variant(0x3000, [3, 2, 1, 0])
                control(corrupted)
                self.assertNotEqual(canonical_candidates(corrupted), self.expected)


if __name__ == "__main__":
    unittest.main()
