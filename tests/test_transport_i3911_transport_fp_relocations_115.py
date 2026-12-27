"""Verification tests for RE-012-i3911-transport-fp-relocations (issue #3911, component transport)."""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
PACKET_DIR = REPO_ROOT / "research/work-items/RE-012-i3911-transport-fp-relocations"
sys.path.insert(0, str(REPO_ROOT / "tools"))
import byte_progress as bp  # noqa: E402
import verify_packets as vp  # noqa: E402


class TestTransportFpRelocations115(unittest.TestCase):
    def test_manifest_integrity(self) -> None:
        manifest = PACKET_DIR / "MANIFEST.sha256"
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-i3911-transport-fp-relocations/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'comparison.json', 'offline.log', 'placed.bin', 'previous.json', 'rebuild.py'])
        rows = vp.parse_manifest(manifest)
        self.assertGreaterEqual(len(rows), 5)
        for want, rel in rows:
            target = PACKET_DIR / rel
            self.assertTrue(target.is_file(), f"Missing manifest file: {rel}")
            actual = hashlib.sha256(target.read_bytes()).hexdigest()
            self.assertEqual(actual, want, f"SHA-256 mismatch for {rel}")

    def test_rebuild_check_and_negative_controls(self) -> None:
        res = subprocess.run(
            [sys.executable, "-B", str(PACKET_DIR / "rebuild.py"), "--check"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0, msg=res.stdout + res.stderr)
        self.assertIn("CHECK PASS: 34/34 first-party transport FDEs 100% raw-equal", res.stdout)

        doc = json.loads((PACKET_DIR / "comparison.json").read_text(encoding="utf-8"))
        summary = doc["summary"]
        self.assertEqual(summary["windows"], 34)
        self.assertEqual(summary["raw_equal_windows"], 34)
        self.assertEqual(summary["total_bytes"], 6183)
        self.assertEqual(summary["raw_equal_bytes_before"], 5513)
        self.assertEqual(summary["raw_equal_bytes_after"], 6183)
        self.assertEqual(summary["raw_equal_bytes_gain"], 670)
        self.assertEqual(summary["relocations_placed"], 181)
        self.assertEqual(summary["remaining_relocations"], 0)
        controls = summary["controls"]
        self.assertEqual(controls["reversibility_ok"], 34)
        self.assertEqual(controls["plus8_tested"], 181)
        self.assertEqual(controls["plus8_rejected"], 181)
        self.assertEqual(controls["jt_plus4_tested"], 6)
        self.assertEqual(controls["jt_plus4_rejected"], 6)
        self.assertEqual(controls["bitflip_tested"], 34)
        self.assertEqual(controls["bitflip_rejected"], 34)

    def test_staged_byte_progress_coverage(self) -> None:
        doc = json.loads((PACKET_DIR / "comparison.json").read_text(encoding="utf-8"))
        prev_entries = json.loads((PACKET_DIR / "previous.json").read_text(encoding="utf-8"))
        prev_by_id = {w["id"]: w for w in prev_entries}
        placed_sha = hashlib.sha256((PACKET_DIR / "placed.bin").read_bytes()).hexdigest()
        comp_sha = hashlib.sha256((PACKET_DIR / "comparison.json").read_bytes()).hexdigest()

        base_reg = bp.load_registry(REPO_ROOT)
        comps = json.loads((REPO_ROOT / "research/components.json").read_text(encoding="utf-8"))["components"]
        packet_rel = "research/work-items/RE-012-i3911-transport-fp-relocations"

        upgraded_by_id = {}
        for r in doc["records"]:
            orig = prev_by_id[r["id"]]
            upgraded_by_id[r["id"]] = {
                "id": r["id"],
                "label": orig["label"],
                "component": "transport",
                "target": "node115",
                "start": r["start"],
                "end": r["end"],
                "target_body_sha256": r["target_body_sha256"],
                "source": {
                    "path": f"{packet_rel}/placed.bin",
                    "encoding": "binary",
                    "offset": r["placed_offset"],
                    "length": r["length"],
                    "body_sha256": r["placed_sha256"],
                },
                "source_kind": "placed first-party clean-room rebuild",
                "boundary_basis": (
                    orig["boundary_basis"]
                    + " All compiler relocation fields independently placed from ELF metadata/witnesses."
                ),
                "evidence": f"{packet_rel}/comparison.json",
                "relocations": None,
                "prior_candidate": orig,
            }

        base_reg["evidence_sha256"][f"{packet_rel}/placed.bin"] = placed_sha
        base_reg["evidence_sha256"][f"{packet_rel}/comparison.json"] = comp_sha
        base_reg["windows"] = [upgraded_by_id.get(w["id"], w) for w in base_reg["windows"]]

        staged_dir = REPO_ROOT / "work/i3911"
        staged_dir.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".json", dir=staged_dir, delete=True, encoding="utf-8"
        ) as tmp:
            json.dump(base_reg, tmp)
            tmp.flush()
            rel_tmp = Path(tmp.name).relative_to(REPO_ROOT)
            cov = bp.load_coverage(REPO_ROOT, str(rel_tmp), comps)

        by_id = {w["id"]: w for w in cov["windows"]}
        for r in doc["records"]:
            row = by_id[r["id"]]
            self.assertTrue(row["raw_equal"], f"Not raw_equal: {r['id']}")
            self.assertTrue(row["relocation_qualified"], f"Not qualified: {r['id']}")
            self.assertEqual(row["relocation_bytes"], 0)
            self.assertEqual(row["bytes"], r["length"])
        self.assertGreaterEqual(cov["components"]["transport"]["raw_equal_windows"], 34)


if __name__ == "__main__":
    unittest.main()
