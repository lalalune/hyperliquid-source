"""Tests for RE-008-i3926-consensus-bound-relocations (Node #115 consensus, Refs #3926)."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET_DIR = ROOT / "research" / "work-items" / "RE-008-i3926-consensus-bound-relocations"
PACKET_REL = PACKET_DIR.relative_to(ROOT).as_posix()

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402
import verify_packets  # noqa: E402


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class ConsensusBoundRelocationsTest(unittest.TestCase):
    def test_manifest_and_disjointness(self) -> None:
        manifest = PACKET_DIR / "MANIFEST.sha256"
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-008-i3926-consensus-bound-relocations/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'comparison.json', 'inputs.json', 'placed.bin', 'rebuild.py', 'rejected.bin'])
        self.assertTrue(manifest.is_file())
        rows = verify_packets.parse_manifest(manifest)
        self.assertEqual(len(rows), 6)
        for want, rel in rows:
            target = (PACKET_DIR / rel).resolve()
            self.assertTrue(target.is_relative_to(ROOT))
            self.assertTrue(target.is_file(), rel)
            self.assertEqual(_sha256(target), want, rel)

        comp = json.loads((PACKET_DIR / "comparison.json").read_text(encoding="utf-8"))
        ours = {r["id"] for r in comp["records"]}
        self.assertEqual(len(ours), 22)
        for prior in [
            "RE-008-i3926-consensus-peer-relocations/comparison.json",
            "RE-008-i3926-consensus-relocations-wave2/comparison.json",
            "RE-008-i3926-consensus-serialize-relocations/comparison.json",
        ]:
            p = ROOT / "research" / "work-items" / prior
            if p.is_file():
                d = json.loads(p.read_text(encoding="utf-8"))
                prior_ids = {r["id"] for r in d.get("windows", d.get("records", []))}
                self.assertEqual(ours & prior_ids, set(), prior)

    def test_deterministic_zero_peeking_rebuild_and_controls(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-O", str(PACKET_DIR / "rebuild.py"), "--check"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
        self.assertIn("PASS: 22/22 consensus bound windows 100% raw-equal", proc.stdout)
        self.assertIn("10206/10206 B", proc.stdout)
        self.assertIn("100/100 relocs placed, 0 open, 0 mismatches", proc.stdout)

        comp = json.loads((PACKET_DIR / "comparison.json").read_text(encoding="utf-8"))
        nc = comp["summary"]["negative_controls"]
        self.assertEqual(nc["shift8_rejected"], 100)
        self.assertEqual(nc["start4_rejected"], 22)
        self.assertEqual(nc["bitflip_rejected"], 22)
        self.assertEqual(nc["reversals_ok"], 22)

    def test_staged_byte_progress_upgrades_all_22_to_raw_equal(self) -> None:
        comp = json.loads((PACKET_DIR / "comparison.json").read_text(encoding="utf-8"))
        by_id = {r["id"]: r for r in comp["records"]}

        bw = byte_progress.load_registry(ROOT)
        bw.pop("shards", None)
        components = json.loads((ROOT / "research" / "components.json").read_text(encoding="utf-8"))["components"]
        bw["evidence_sha256"][f"{PACKET_REL}/placed.bin"] = _sha256(PACKET_DIR / "placed.bin")
        bw["evidence_sha256"][f"{PACKET_REL}/comparison.json"] = _sha256(PACKET_DIR / "comparison.json")

        upgraded = 0
        for w in bw["windows"]:
            r = by_id.get(w["id"])
            if r is None:
                continue
            w["source"] = {
                "path": f"{PACKET_REL}/placed.bin",
                "encoding": "binary",
                "offset": r["placed_offset"],
                "body_sha256": r["placed_sha256"],
            }
            w["evidence"] = f"{PACKET_REL}/comparison.json"
            w["relocations"] = []
            upgraded += 1
        self.assertEqual(upgraded, 22)

        work_dir = ROOT / "work"
        work_dir.mkdir(exist_ok=True)
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".json", dir=str(work_dir), delete=True, encoding="utf-8"
        ) as tmp:
            json.dump(bw, tmp)
            tmp.flush()
            rel_tmp = Path(tmp.name).resolve().relative_to(ROOT.resolve()).as_posix()
            cov = byte_progress.load_coverage(ROOT, rel_tmp, components)
        cov_by_id = {w["id"]: w for w in cov["windows"]}
        for wid in by_id:
            self.assertIn(wid, cov_by_id)
            self.assertTrue(cov_by_id[wid]["raw_equal"], wid)
            self.assertEqual(cov_by_id[wid]["relocation_bytes"], 0, wid)
            self.assertEqual(cov_by_id[wid]["non_relocation_difference_offsets"], [], wid)


if __name__ == "__main__":
    unittest.main()
