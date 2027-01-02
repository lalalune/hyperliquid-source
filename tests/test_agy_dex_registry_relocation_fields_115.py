"""Pure-stdlib verification tests for research/work-items/RE-001-node115-agy-dex-registry-relocation-fields."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.append(str(ROOT / "research/work-items/RE-001-node115-function-owners"))
from moved import restore  # noqa: E402  two windows went to exchange after this packet (moved-windows.tsv)

PKT = ROOT / "research/work-items/RE-001-node115-agy-dex-registry-relocation-fields"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


class AgyDexRegistryRelocationFields115Tests(unittest.TestCase):
    def test_manifest_sha256(self) -> None:
        lines = [l.strip() for l in (PKT / "MANIFEST.sha256").read_text(encoding='utf-8').splitlines() if l.strip()]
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
        recs = json.loads((PKT / "records.json").read_text(encoding='utf-8'))["records"]
        rec_by_id = {r["id"]: r for r in recs}
        idx = json.loads((ROOT / "research/byte-windows.json").read_text(encoding='utf-8'))
        ev_pins = idx["evidence_sha256"]
        self.assertIn("research/work-items/RE-001-node115-agy-dex-registry-relocation-fields/records.json", ev_pins)
        self.assertIn("research/work-items/RE-001-node115-agy-dex-registry-relocation-fields/placed.bin", ev_pins)
        self.assertEqual(
            ev_pins["research/work-items/RE-001-node115-agy-dex-registry-relocation-fields/records.json"],
            hashlib.sha256((PKT / "records.json").read_bytes()).hexdigest(),
        )
        self.assertEqual(
            ev_pins["research/work-items/RE-001-node115-agy-dex-registry-relocation-fields/placed.bin"],
            hashlib.sha256((PKT / "placed.bin").read_bytes()).hexdigest(),
        )

        # Subset-scoped check: every window in records.json is promoted raw-equal with prior_candidate
        found = {}
        for w in idx.get("windows", []):
            if w["id"] in rec_by_id:
                found[w["id"]] = w
        for sp in idx.get("shards", []):
            sd = json.loads((ROOT / sp).read_text(encoding='utf-8'))
            for w in sd.get("windows", []):
                if w["id"] in rec_by_id:
                    found[w["id"]] = w

        self.assertEqual(len(found), len(rec_by_id))
        placed = (PKT / "placed.bin").read_bytes()
        for wid, rec in rec_by_id.items():
            w = found[wid]
            if w["component"] != "dex-registry":  # a recorded owner move
                w, = restore([w])
            self.assertEqual(w["component"], "dex-registry")
            self.assertEqual(w["start"], rec["start"])
            self.assertEqual(w["end"], rec["end"])
            self.assertIsNone(w.get("relocations"))
            self.assertIn("prior_candidate", w)
            self.assertEqual(w["source"]["path"], "research/work-items/RE-001-node115-agy-dex-registry-relocation-fields/placed.bin")
            self.assertEqual(w["source"]["offset"], rec["placed_offset"])
            self.assertEqual(w["source"]["length"], rec["size"])
            body = placed[rec["placed_offset"]:rec["placed_offset"] + rec["size"]]
            self.assertEqual(hashlib.sha256(body).hexdigest(), w["target_body_sha256"])


if __name__ == "__main__":
    unittest.main()
