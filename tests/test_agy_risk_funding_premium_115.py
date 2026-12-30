"""Subset-scoped pure-stdlib verification for RE-007-node115-agy-risk-funding-premium."""
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-007-node115-agy-risk-funding-premium"
SHARD = ROOT / "research/byte-windows/agy-risk-funding-premium.json"
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402


def have_rustc_195() -> bool:
    if shutil.which("rustc") is None:
        return False
    r = subprocess.run(["rustc", "+1.95.0", "--version"], capture_output=True, text=True, check=False)
    return r.returncode == 0 and r.stdout.strip() == "rustc 1.95.0 (59807616e 2026-04-14)"


class TestAgyRiskFundingPremium115(unittest.TestCase):
    def test_manifest_hygiene_and_self_test(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-007-node115-agy-risk-funding-premium/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/hl_base/Cargo.toml', 'harness/hl_base/src/lib.rs', 'harness/src/main.rs', 'placed.bin', 'rebuilt.bin', 'records.json', 'verify.py'])
        for line in (PKT / "MANIFEST.sha256").read_text().splitlines():
            h, fn = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PKT / fn).read_bytes()).hexdigest(), h, fn)
        lock = (PKT / "harness/Cargo.lock").read_text()
        self.assertNotIn("registry+", lock)
        self.assertNotIn("source = ", lock)
        for rs in (PKT / "harness").rglob("*.rs"):
            self.assertIn("#![forbid(unsafe_code)]", rs.read_text(), str(rs))
        r = subprocess.run(
            [sys.executable, "-B", str(PKT / "verify.py"), "--self-test"],
            cwd=ROOT, capture_output=True, text=True, check=False,
        )
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("SELF-TEST PASS: 1 windows (1188/1188 B raw-equal, 36 relocations audited, 7/7 static controls rejected)", r.stdout)

    def test_rebuild_deterministic_and_mutation_control(self) -> None:
        if not have_rustc_195():
            self.skipTest("rustc +1.95.0 not installed")
        r = subprocess.run(
            [sys.executable, "-B", str(PKT / "verify.py"), "--rebuild", "--check"],
            cwd=ROOT, capture_output=True, text=True, check=False,
        )
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("REBUILD PASS:", r.stdout)

    def test_registry_raw_equal_prior_candidate_and_zero_overlaps(self) -> None:
        bw_raw = (ROOT / "research/byte-windows.json").read_text()
        self.assertEqual(len(bw_raw.splitlines()), 1, "research/byte-windows.json must remain compact single-line")
        bw = json.loads(bw_raw)
        self.assertIn("research/byte-windows/agy-risk-funding-premium.json", bw["shards"])
        ev = bw["evidence_sha256"]
        for rel in (
            "research/byte-windows/agy-risk-funding-premium.json",
            "research/work-items/RE-007-node115-agy-risk-funding-premium/rebuilt.bin",
            "research/work-items/RE-007-node115-agy-risk-funding-premium/placed.bin",
            "research/work-items/RE-007-node115-agy-risk-funding-premium/records.json",
        ):
            self.assertEqual(ev.get(rel), hashlib.sha256((ROOT / rel).read_bytes()).hexdigest(), rel)

        reg = byte_progress.load_registry(ROOT)
        by_id = {w["id"]: w for w in reg["windows"]}
        doc = json.loads((PKT / "records.json").read_text())
        raw = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        text_sec = next(s for s in byte_progress.sections(raw) if s["name"] == ".text")
        rebuilt_blob = (PKT / "rebuilt.bin").read_bytes()
        placed_blob = (PKT / "placed.bin").read_bytes()

        our_ids = set()
        for rec in doc["records"]:
            wid = rec["id"]
            our_ids.add(wid)
            w = by_id[wid]
            self.assertEqual(w["component"], "risk")
            self.assertNotIn("dependency", w)
            self.assertIsNone(w["relocations"])
            self.assertIn("prior_candidate", w)

            fo = text_sec["offset"] + rec["start"] - text_sec["address"]
            tb = raw[fo:fo + rec["size"]]
            pb = placed_blob[rec["placed_offset"]:rec["placed_offset"] + rec["size"]]
            sb = rebuilt_blob[rec["rebuilt_offset"]:rec["rebuilt_offset"] + rec["size"]]

            res_placed = byte_progress.compare(pb, tb, [])
            self.assertTrue(res_placed["raw_equal"], wid)
            self.assertEqual(res_placed["bytes"], 1188)

            res_prior = byte_progress.compare(sb, tb, rec["relocations"])
            self.assertTrue(res_prior["relocation_qualified"], wid)
            self.assertEqual(res_prior["bytes"], 1188)

        all_ranges = sorted(
            (int(w["start"], 16) if isinstance(w["start"], str) else int(w["start"]),
             int(w["end"], 16) if isinstance(w["end"], str) else int(w["end"]),
             w["id"])
            for w in reg["windows"]
        )
        for (a0, a1, id0), (b0, b1, id1) in zip(all_ranges, all_ranges[1:]):
            if id0 in our_ids or id1 in our_ids:
                self.assertLessEqual(a1, b0, f"overlap {id0} vs {id1}")


if __name__ == "__main__":
    unittest.main()
