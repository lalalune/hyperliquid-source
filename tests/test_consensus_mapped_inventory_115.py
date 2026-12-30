import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-008-node115-consensus-mapped-inventory"


class ConsensusMappedInventory115Test(unittest.TestCase):
    def test_manifest_sha256(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-008-node115-consensus-mapped-inventory/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'inventory.tsv', 'offline.log', 'records.json', 'verify.py'])
        mf = PKT / "MANIFEST.sha256"
        self.assertTrue(mf.is_file())
        checked = 0
        for line in mf.read_text().splitlines():
            if not line.strip():
                continue
            digest, rel = line.split(None, 1)
            path = PKT / rel
            self.assertTrue(path.is_file(), f"missing {rel}")
            self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), digest, rel)
            checked += 1
        self.assertGreaterEqual(checked, 4)

    def test_verify_self_test_and_union_coverage(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(PKT / "verify.py"), "--self-test"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn("PASS: unified=", proc.stdout)
        self.assertIn("controls=6/6 rejected", proc.stdout)
        rec = json.loads((PKT / "records.json").read_text())
        sc = rec["source_counts"]
        self.assertEqual(sc["consensus_source_files"], 17)
        self.assertEqual(sc["panic_locations_verified"], 115)
        self.assertEqual(sc["closure_unique_fdes"], 68)
        self.assertEqual(sc["crate_map_core_fdes"], 8)
        self.assertEqual(sc["registered_extent_mismatches"], 0)
        self.assertGreaterEqual(sc["registered_consensus_windows"], 620)
        self.assertGreaterEqual(sc["implementation_paths_verified"], 21)
        self.assertGreaterEqual(sc["unified_distinct_fdes"], 800)
        self.assertTrue(all(rec["core_hotstuff_checks"].values()))


if __name__ == "__main__":
    unittest.main()
