import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-015-node115-info-api-mapped-inventory"


class InfoApiMappedInventory115Test(unittest.TestCase):
    def test_manifest_sha256(self) -> None:
        mf = PKT / "MANIFEST.sha256"
        self.assertTrue(mf.is_file())
        entries = []
        for line in mf.read_text().splitlines():
            if not line.strip():
                continue
            digest, rel = line.split(None, 1)
            path = PKT / rel
            self.assertTrue(path.is_file(), f"missing {rel}")
            self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), digest, rel)
            entries.append(rel)
        # The exact entry list, so a dropped line replaced by a duplicate cannot pass.
        self.assertEqual(
            sorted(entries),
            sorted([
                "README.md",
                "caller_walk.py",
                "inventory.tsv",
                "offline.log",
                "records.json",
                "tailcalls.py",
                "verify.py",
                "vtables.py",
            ]),
        )
        self.assertEqual(len(entries), 8)

    def test_verify_self_test_and_union_coverage(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-B", str(PKT / "verify.py"), "--self-test"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn("PASS: owned=", proc.stdout)
        self.assertIn("controls=7/7 rejected", proc.stdout)
        rec = json.loads((PKT / "records.json").read_text())
        sc0 = rec["source_counts"]
        self.assertEqual(rec["total_function_windows_for_identity"], sc0["unified_owned_fdes"] + sc0["callee_only_fdes"] + sc0["vtable_slot_fdes"])
        self.assertEqual(rec["total_function_windows_for_identity"], sc0["identity_scope_fdes"])
        self.assertIn("total_function_windows_for_identity=", proc.stdout)
        sc = rec["source_counts"]
        # 131 legacy closure FDEs, less the two that RE-015-node115-info-api-core-owners moved to node-runtime.
        self.assertEqual(sc["closure_location_fdes"], 129)
        self.assertEqual(sc["owner_moved"].get("0x2aeaef0"), "node-runtime")
        self.assertEqual(sc["owner_moved"].get("0x2cb6500"), "node-runtime")
        owned = {line.split("\t")[0] for line in (PKT / "inventory.tsv").read_text().splitlines()[1:]
                 if line.split("\t")[3] == "info_api_owned"}
        self.assertFalse(owned & set(sc["owner_moved"]))
        self.assertEqual(sc["registered_extent_mismatches"], 0)
        self.assertGreaterEqual(sc["registered_info_api_windows"], 417)
        self.assertGreaterEqual(sc["unified_owned_fdes"], 560)
        self.assertGreaterEqual(sc["owned_nonpanic_fdes"], 400)
        ba = rec["binary_anchors"]
        self.assertEqual(ba["locations_verified"], 43)
        self.assertEqual(ba["info_request_variants_verified"], 55)
        self.assertEqual(len(ba["jump_tables"]), 5)
        self.assertTrue(all(v["in_owned_set"] for v in rec["key_entrypoints_verified"].values()))


if __name__ == "__main__":
    unittest.main()
