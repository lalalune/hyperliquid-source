"""Tests for RE-008 node #115 consensus b3 clean-room reconstruction (+1,321 B raw-equal)."""
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-008-node115-agy-consensus-b3"
SHARD = ROOT / "research/byte-windows/agy-consensus-b3.json"
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402
import verify_packets  # noqa: E402


def have_rustc_195() -> bool:
    if shutil.which("rustc") is None:
        return False
    r = subprocess.run(["rustc", "+1.95.0", "--version"], capture_output=True, text=True, check=False)
    return r.returncode == 0 and r.stdout.strip() == "rustc 1.95.0 (59807616e 2026-04-14)"


class TestAgyConsensusB3115(unittest.TestCase):
    def test_manifest_hygiene_and_self_test(self) -> None:
        entries = verify_packets.parse_manifest(PKT / "MANIFEST.sha256")
        self.assertEqual(len(entries), 8)
        for expected, fn in entries:
            self.assertEqual(hashlib.sha256((PKT / fn).read_bytes()).hexdigest(), expected, fn)
        for rs in (PKT / "src").glob("*.rs"):
            txt = rs.read_text(encoding='utf-8')
            self.assertIn("#![forbid(unsafe_code)]", txt, str(rs))
            self.assertNotIn("asm!", txt, str(rs))
            self.assertNotIn("global_asm!", txt, str(rs))
            self.assertNotIn("include_bytes!", txt, str(rs))
        r = subprocess.run(
            [sys.executable, "-B", str(PKT / "verify.py"), "--self-test"],
            cwd=ROOT, capture_output=True, text=True, check=False,
        )
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn(
            "SELF-TEST PASS: 1 window (1321/1321 B raw-equal, 4 relocations audited, 7/7 static controls rejected)",
            r.stdout,
        )

    def test_rebuild_deterministic_unwind_and_behavior(self) -> None:
        if not have_rustc_195():
            self.skipTest("rustc +1.95.0 not installed")
        r = subprocess.run(
            [sys.executable, "-B", str(PKT / "verify.py"), "--rebuild", "--check"],
            cwd=ROOT, capture_output=True, text=True, check=False,
        )
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("REBUILD PASS:", r.stdout)

    def test_registry_raw_equal_prior_candidate_and_zero_overlaps(self) -> None:
        bw_raw = (ROOT / "research/byte-windows.json").read_text(encoding='utf-8')
        self.assertEqual(len(bw_raw.splitlines()), 1, "research/byte-windows.json must remain compact single-line")
        bw = json.loads(bw_raw)
        self.assertIn("research/byte-windows/agy-consensus-b3.json", bw["shards"])
        ev = bw["evidence_sha256"]
        for rel in (
            "research/byte-windows/agy-consensus-b3.json",
            "research/work-items/RE-008-node115-agy-consensus-b3/rebuilt.bin",
            "research/work-items/RE-008-node115-agy-consensus-b3/placed.bin",
            "research/work-items/RE-008-node115-agy-consensus-b3/records.json",
        ):
            self.assertEqual(ev.get(rel), hashlib.sha256((ROOT / rel).read_bytes()).hexdigest(), rel)

        reg = byte_progress.load_registry(ROOT)
        by_id = {w["id"]: w for w in reg["windows"]}
        doc = json.loads((PKT / "records.json").read_text(encoding='utf-8'))
        raw = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        text_sec = next(s for s in byte_progress.sections(raw) if s["name"] == ".text")
        rebuilt_blob = (PKT / "rebuilt.bin").read_bytes()
        placed_blob = (PKT / "placed.bin").read_bytes()

        our_ids = set()
        for rec in doc["records"]:
            wid = rec["id"]
            our_ids.add(wid)
            w = by_id[wid]
            self.assertEqual(w["component"], "consensus")
            self.assertNotIn("dependency", w)
            self.assertIsNone(w["relocations"])
            self.assertIn("prior_candidate", w)

            fo = text_sec["offset"] + rec["start"] - text_sec["address"]
            tb = raw[fo:fo + rec["size"]]
            pb = placed_blob[rec["placed_offset"]:rec["placed_offset"] + rec["size"]]
            sb = rebuilt_blob[rec["rebuilt_offset"]:rec["rebuilt_offset"] + rec["size"]]

            res_placed = byte_progress.compare(pb, tb, [])
            self.assertTrue(res_placed["raw_equal"], wid)
            self.assertEqual(res_placed["bytes"], rec["size"])

            res_prior = byte_progress.compare(sb, tb, rec["relocations"])
            self.assertTrue(res_prior["relocation_qualified"], wid)
            self.assertEqual(res_prior["bytes"], rec["size"])

        all_ranges = sorted(
            (int(w["start"], 16) if isinstance(w["start"], str) else int(w["start"]),
             int(w["end"], 16) if isinstance(w["end"], str) else int(w["end"]),
             w["id"])
            for w in reg["windows"]
            if w.get("target") == "node115" and w.get("section", ".text") == ".text"
        )
        for (a0, a1, id0), (b0, b1, id1) in zip(all_ranges, all_ranges[1:]):
            if id0 in our_ids or id1 in our_ids:
                self.assertLessEqual(a1, b0, f"overlap {id0} vs {id1}")


if __name__ == "__main__":
    unittest.main()
