"""Offline verification and negative controls for RE-015-i3909-cgu-reloc-placements (Issue #3909)."""

from __future__ import annotations

import hashlib
import json
import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research" / "work-items" / "RE-015-i3909-cgu-reloc-placements"

sys.path.insert(0, str(ROOT / "tools"))
sys.path.insert(0, str(PACKET))
from byte_progress import compare  # noqa: E402
import rebuild  # noqa: E402


class ConstantsCguRelocPlacementsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.img = rebuild.NodeImage()
        cls.comp = json.loads((PACKET / "linked-comparison.json").read_text(encoding="utf-8"))
        cls.pred = json.loads((PACKET / "predictions.json").read_text(encoding="utf-8"))
        cls.blob = (PACKET / "linked-code.bin").read_bytes()

    def test_manifest_sha256_complete(self) -> None:
        manifest = (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines()
        self.assertEqual({line.split("  ", 1)[1] for line in manifest if line.strip()}, {'README.md', 'rebuild.py', 'linked-code.bin', 'linked-comparison.json', 'predictions.json', 'offline.log', 'harness/Cargo.toml', 'harness/Cargo.lock', 'harness/chain_fmt.rs', 'harness/app/Cargo.toml', 'harness/app/src/main.rs', 'harness/global_constants/Cargo.toml', 'harness/global_constants/src/lib.rs', 'harness/global_constants/src/aws_name.rs', 'harness/global_constants/src/static_config.rs'})
        for line in manifest:
            if not line.strip():
                continue
            want, rel = line.split("  ", 1)
            target = PACKET / rel
            self.assertTrue(target.is_file(), f"missing manifest file {rel}")
            got = hashlib.sha256(target.read_bytes()).hexdigest()
            self.assertEqual(got, want, f"digest mismatch for {rel}")

    def test_summary_and_raw_equal_counts(self) -> None:
        s = self.comp["summary"]
        self.assertEqual(self.comp["target_sha256"], rebuild.TARGET_SHA256)
        self.assertEqual(s["windows_processed"], 28)
        self.assertEqual(s["already_raw_equal_skipped"], 11)
        self.assertEqual(s["first_party_windows_processed"], 22)
        self.assertEqual(s["dependency_windows_processed"], 6)
        self.assertEqual(s["total_bytes"], 18345)
        self.assertEqual(s["placed_relocations"], 366)
        self.assertEqual(s["residual_relocations"], 12)
        self.assertEqual(s["newly_raw_equal_windows"], 26)
        self.assertEqual(s["newly_raw_equal_first_party_windows"], 21)
        self.assertEqual(s["newly_raw_equal_dependency_windows"], 5)
        self.assertEqual(s["partial_windows_remaining"], 2)
        self.assertEqual(s["raw_equal_bytes_after"], 18297)
        self.assertEqual(sum(s["placement_basis_counts"].values()), 366)

    def test_committed_check_and_negative_controls(self) -> None:
        summary = rebuild.check_committed(self.img)
        self.assertEqual(summary["placed_relocations"], 366)
        self.assertEqual(summary["newly_raw_equal_windows"], 26)

    def test_first_party_functions_raw_equal_and_zero_vendor_rewrites(self) -> None:
        raw_eq_vas = {r["start"] for r in self.comp["records"] if r["raw_equal"]}
        expected_fp_raw_eq = {
            0x1772FA0,  # aws_name_path
            0x1773FD0,  # read_aws_name_fallback
            0x1774100,  # AwsName::__FieldVisitor::visit_str
            0x1774E40,  # VariantNotFound::fmt
            0x1774E60,  # AwsName::fmt
            0x1775500,  # AwsName::from_str
            0x17780C0,  # cham_dir
            0x1778270,  # cham_dir panic
            0x17782E0,  # home_dir
            0x17783E0,  # read_aws_name
            0x17785F0,  # StaticConfig::new
            0x1778C60,  # Chain::fmt
        }
        self.assertTrue(expected_fp_raw_eq.issubset(raw_eq_vas))
        residual_vas = {r["start"] for r in self.comp["records"] if r["relocations"]}
        self.assertEqual(residual_vas, {0x1773070, 0x17771B0})
        for r in self.comp["records"]:
            for pf in r["placed_fields"]:
                self.assertNotIn("z_vendor", pf.get("basis", ""))

    def test_peek_error_and_aws_table_swap_controls_fail(self) -> None:
        pair = self.pred["anchors"]["cgu_residual_pair"]
        peek_va = int(pair["peek_error"], 16)
        err_va = int(pair["error"], 16)
        other_table = int(self.pred["anchors"]["other_aws_table_va"], 16)

        peek_swaps = 0
        table_swaps = 0
        for rec in self.comp["records"]:
            va, end = rec["start"], rec["end"]
            t_bytes = self.img.text_slice(va, end)
            code = self.blob[rec["source_offset"] : rec["source_offset"] + rec["length"]]
            for pf in rec["placed_fields"]:
                if pf["basis"] == "cgu_residual_pair_body":
                    alt = err_va if pf["destination"] == peek_va else peek_va
                    mut = bytearray(code)
                    struct.pack_into("<i", mut, pf["offset"], alt + pf["addend"] - (va + pf["offset"]))
                    self.assertFalse(compare(bytes(mut), t_bytes, rec["relocations"])["relocation_qualified"])
                    peek_swaps += 1
                elif pf["basis"] == "relro_aws_table":
                    mut = bytearray(code)
                    struct.pack_into("<i", mut, pf["offset"], other_table + pf["addend"] - (va + pf["offset"]))
                    self.assertFalse(compare(bytes(mut), t_bytes, rec["relocations"])["relocation_qualified"])
                    table_swaps += 1
        self.assertEqual(peek_swaps, 16)
        self.assertEqual(table_swaps, 1)


if __name__ == "__main__":
    unittest.main()
