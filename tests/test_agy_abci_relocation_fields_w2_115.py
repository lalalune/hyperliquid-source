"""Tests for RE-009 node #115 abci audited relocation-field placement wave-2 (22 windows)."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-009-node115-agy-abci-relocation-fields-w2"
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402


class TestAgyAbciRelocationFieldsW2115(unittest.TestCase):
    def test_manifest_and_verify_self_test(self) -> None:
        for line in (PKT / "MANIFEST.sha256").read_text().splitlines():
            h, fn = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PKT / fn).read_bytes()).hexdigest(), h, fn)
        r = subprocess.run(
            [sys.executable, "-B", str(PKT / "verify.py"), "--self-test"],
            cwd=ROOT, capture_output=True, text=True, check=False,
        )
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("SELF-TEST PASS: 22 windows (3795/3795 B raw-equal, 91 relocations audited, 8/8 controls rejected)", r.stdout)

    def test_registry_subset_raw_equal_and_zero_overlaps(self) -> None:
        doc = json.loads((PKT / "records.json").read_text())
        promoted_ids = {rec["id"]: rec for rec in doc["records"]}
        self.assertEqual(len(promoted_ids), 22)

        reg = byte_progress.load_registry(ROOT)
        by_id = {w["id"]: w for w in reg["windows"]}
        for wid, rec in promoted_ids.items():
            self.assertIn(wid, by_id, f"missing promoted window {wid}")
            w = by_id[wid]
            self.assertEqual(w.get("component"), "abci", wid)
            self.assertNotIn("dependency", w)
            self.assertIsNone(w.get("relocations"))
            self.assertIn("prior_candidate", w)
            self.assertEqual(w["source"]["path"], "research/work-items/RE-009-node115-agy-abci-relocation-fields-w2/placed.bin")
            self.assertEqual(w["source"]["body_sha256"], rec["placed_body_sha256"])

        all_ranges = []
        for w in reg["windows"]:
            st = int(w["start"], 16) if isinstance(w["start"], str) else int(w["start"])
            en = int(w["end"], 16) if isinstance(w["end"], str) else int(w["end"])
            all_ranges.append((st, en, w["id"]))
        all_ranges.sort()
        for (a0, a1, id0), (b0, b1, id1) in zip(all_ranges, all_ranges[1:]):
            if id0 in promoted_ids or id1 in promoted_ids:
                self.assertLessEqual(a1, b0, f"overlap {id0} [{a0:#x},{a1:#x}) vs {id1} [{b0:#x},{b1:#x})")

        raw = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        text_sec = next(s for s in byte_progress.sections(raw) if s["name"] == ".text")
        placed_blob = (PKT / "placed.bin").read_bytes()
        for wid, rec in promoted_ids.items():
            st, sz = rec["start"], rec["size"]
            off = text_sec["offset"] + (st - text_sec["address"])
            cand = placed_blob[rec["placed_offset"]:rec["placed_offset"] + sz]
            res = byte_progress.compare(cand, raw[off:off + sz], [])
            self.assertTrue(res["raw_equal"], wid)
            self.assertEqual(res["relocation_bytes"], 0, wid)

        # Verify 0 non-empty relocation windows remain in first-party abci
        rem = []
        for w in reg["windows"]:
            if w.get("component") == "abci" and not w.get("dependency") and w.get("relocations"):
                rel = w["relocations"]
                if isinstance(rel, dict):
                    cur = json.loads((ROOT / rel["path"]).read_text())
                    for p in rel["pointer"]:
                        cur = cur[p]
                    rel = cur
                if rel:
                    rem.append(w["id"])
        self.assertEqual(rem, [])


if __name__ == "__main__":
    unittest.main()
