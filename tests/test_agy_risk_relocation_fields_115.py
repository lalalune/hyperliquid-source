"""Pure-stdlib verification tests for research/work-items/RE-007-node115-agy-risk-relocation-fields."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

from replaced_rows import owner_moved

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-007-node115-agy-risk-relocation-fields"


class AgyRiskRelocationFields115Tests(unittest.TestCase):
    def test_manifest_sha256(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-007-node115-agy-risk-relocation-fields/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'placed.bin', 'pre_promotion.json', 'prior_exact_copy_inputs.json', 'records.json', 'verify.py'])
        lines = [l.strip() for l in (PKT / "MANIFEST.sha256").read_text().splitlines() if l.strip()]
        self.assertGreaterEqual(len(lines), 6)
        for line in lines:
            digest, rel = line.split("  ", 1)
            actual = hashlib.sha256((PKT / rel).read_bytes()).hexdigest()
            self.assertEqual(actual, digest, f"MANIFEST mismatch for {rel}")

    def test_verify_self_test(self) -> None:
        r = subprocess.run(
            [sys.executable, "-B", str(PKT / "verify.py"), "--self-test"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("SELF-TEST PASS:", r.stdout)
        self.assertIn("8/8 controls rejected", r.stdout)

    def test_registry_subset_promoted_raw_equal_with_prior_candidate(self) -> None:
        recs = json.loads((PKT / "records.json").read_text())["records"]
        rec_by_id = {r["id"]: r for r in recs}
        idx = json.loads((ROOT / "research/byte-windows.json").read_text())
        ev_pins = idx["evidence_sha256"]
        self.assertIn("research/work-items/RE-007-node115-agy-risk-relocation-fields/records.json", ev_pins)
        self.assertIn("research/work-items/RE-007-node115-agy-risk-relocation-fields/placed.bin", ev_pins)
        self.assertEqual(
            ev_pins["research/work-items/RE-007-node115-agy-risk-relocation-fields/records.json"],
            hashlib.sha256((PKT / "records.json").read_bytes()).hexdigest(),
        )
        self.assertEqual(
            ev_pins["research/work-items/RE-007-node115-agy-risk-relocation-fields/placed.bin"],
            hashlib.sha256((PKT / "placed.bin").read_bytes()).hexdigest(),
        )

        found = {}
        for w in idx.get("windows", []):
            if w["id"] in rec_by_id:
                found[w["id"]] = w
        for sp in idx.get("shards", []):
            sd = json.loads((ROOT / sp).read_text())
            for w in sd.get("windows", []):
                if w["id"] in rec_by_id:
                    found[w["id"]] = w

        self.assertEqual(len(found), len(rec_by_id))
        placed = (PKT / "placed.bin").read_bytes()
        for wid, rec in rec_by_id.items():
            w = found[wid]
            if w["component"] != "risk":  # a recorded owner move
                self.assertTrue(owner_moved({**w, "component": "risk"}, w), wid)
            self.assertEqual(w["start"], rec["start"])
            self.assertEqual(w["end"], rec["end"])
            self.assertIsNone(w.get("relocations"))
            self.assertIn("prior_candidate", w)
            self.assertEqual(w["source"]["path"], "research/work-items/RE-007-node115-agy-risk-relocation-fields/placed.bin")
            self.assertEqual(w["source"]["offset"], rec["placed_offset"])
            self.assertEqual(w["source"]["length"], rec["size"])
            body = placed[rec["placed_offset"]:rec["placed_offset"] + rec["size"]]
            self.assertEqual(hashlib.sha256(body).hexdigest(), w["target_body_sha256"])


if __name__ == "__main__":
    unittest.main()
