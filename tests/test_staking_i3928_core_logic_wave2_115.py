"""Tests for node #115 staking core business-logic Wave 2 byte matches (Refs #3928)."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET_DIR = ROOT / "research" / "work-items" / "RE-001-i3928-core-logic-wave2"
PACKET_REL = PACKET_DIR.relative_to(ROOT).as_posix()

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402
import verify_packets  # noqa: E402


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class StakingCoreLogicWave2Test(unittest.TestCase):
    def test_manifest_and_forbid_unsafe(self) -> None:
        manifest = PACKET_DIR / "MANIFEST.sha256"
        self.assertTrue(manifest.is_file())
        rows = verify_packets.parse_manifest(manifest)
        self.assertGreaterEqual(len(rows), 10)
        for want, rel in rows:
            target = (PACKET_DIR / rel).resolve()
            self.assertTrue(target.is_relative_to(ROOT))
            self.assertTrue(target.is_file(), f"Missing manifest file: {rel}")
            self.assertEqual(_sha256(target), want, f"Digest mismatch for {rel}")
        for rs_path in sorted(PACKET_DIR.rglob("*.rs")):
            text = rs_path.read_text(encoding="utf-8")
            self.assertIn("#![forbid(unsafe_code)]", text, f"Missing forbid(unsafe_code) in {rs_path}")

    def test_verify_self_test_and_negative_controls(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-O", str(PACKET_DIR / "verify.py"), "--self-test"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
        self.assertIn("PASS: 4/4 staking Wave 2 FDEs verified", proc.stdout)
        self.assertIn("773 B total", proc.stdout)
        self.assertIn("raw_equal=727 B", proc.stdout)
        self.assertIn("non_reloc_diffs=0", proc.stdout)
        self.assertIn("negative_controls=6/6", proc.stdout)

    def test_staged_byte_progress_coverage_zero_overlaps(self) -> None:
        doc = json.loads((PACKET_DIR / "records.json").read_text(encoding="utf-8"))
        records = doc["records"]
        self.assertEqual(len(records), 4)
        self.assertEqual(doc["summary"]["bytes"], 773)
        self.assertEqual(doc["summary"]["raw_equal_windows"], 1)
        self.assertEqual(doc["summary"]["raw_equal_bytes"], 727)
        self.assertEqual(doc["summary"]["relocation_qualified_windows"], 4)
        self.assertEqual(doc["summary"]["non_relocation_diffs"], 0)

        bw = json.loads((ROOT / "research" / "byte-windows.json").read_text(encoding="utf-8"))
        existing_ranges = [(w["start"], w["end"]) for w in bw["windows"] if w.get("target") == "node115"]
        existing_ids = {w["id"] for w in bw["windows"]}
        components = json.loads((ROOT / "research" / "components.json").read_text(encoding="utf-8"))["components"]

        bw["evidence_sha256"][f"{PACKET_REL}/bodies.bin"] = _sha256(PACKET_DIR / "bodies.bin")
        bw["evidence_sha256"][f"{PACKET_REL}/records.json"] = _sha256(PACKET_DIR / "records.json")
        for idx, r in enumerate(records):
            if r["id"] in existing_ids:
                continue
            for es, ee in existing_ranges:
                self.assertFalse(
                    r["start"] < ee and es < r["end"],
                    "Wave 2 window %s (%#x..%#x) overlaps %#x..%#x" % (r["id"], r["start"], r["end"], es, ee),
                )
            bw["windows"].append(
                {
                    "id": r["id"],
                    "label": r["label"],
                    "component": "staking",
                    "target": "node115",
                    "start": r["start"],
                    "end": r["end"],
                    "target_body_sha256": r["target_body_sha256"],
                    "source": {
                        "path": f"{PACKET_REL}/bodies.bin",
                        "encoding": "binary",
                        "offset": r["source_offset"],
                        "body_sha256": r["source_body_sha256"],
                    },
                    "source_kind": "first-party clean-room rebuild",
                    "boundary_basis": r["boundary_basis"],
                    "evidence": f"{PACKET_REL}/records.json",
                    "relocations": {
                        "path": f"{PACKET_REL}/records.json",
                        "pointer": ["records", idx, "relocations"],
                    },
                }
            )

        work_dir = ROOT / "work"
        work_dir.mkdir(exist_ok=True)
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".json", dir=str(work_dir), delete=True, encoding="utf-8"
        ) as tmp:
            json.dump(bw, tmp)
            tmp.flush()
            rel_tmp = Path(tmp.name).resolve().relative_to(ROOT.resolve()).as_posix()
            cov = byte_progress.load_coverage(ROOT, rel_tmp, components)
        by_id = {w["id"]: w for w in cov["windows"]}
        for r in records:
            self.assertIn(r["id"], by_id)
            self.assertTrue(by_id[r["id"]]["relocation_qualified"])
            self.assertEqual(by_id[r["id"]]["non_relocation_difference_offsets"], [])
        self.assertTrue(by_id["node115-staking-i3928-w2-btree-unit-jailing-search-tree"]["raw_equal"])


if __name__ == "__main__":
    unittest.main()
