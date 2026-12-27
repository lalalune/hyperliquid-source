"""Verification tests for RE-012-i3911-stream-connect-and-drops (issue #3911, component transport)."""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
PACKET_DIR = REPO_ROOT / "research/work-items/RE-012-i3911-stream-connect-and-drops"
sys.path.insert(0, str(REPO_ROOT / "tools"))
import byte_progress as bp  # noqa: E402
import verify_packets as vp  # noqa: E402


class TestTransportStreamConnectAndDrops115(unittest.TestCase):
    def test_manifest_integrity(self) -> None:
        self.assertEqual({line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET_DIR / "MANIFEST.sha256").read_text().splitlines() if line.strip()}, {'Cargo.lock', 'Cargo.toml', 'README.md', 'bodies.bin', 'offline.log', 'rebuild.py', 'records.json', 'src/main.rs'})
        manifest = PACKET_DIR / "MANIFEST.sha256"
        rows = vp.parse_manifest(manifest)
        self.assertGreaterEqual(len(rows), 7)
        for want, rel in rows:
            target = PACKET_DIR / rel
            self.assertTrue(target.is_file(), f"Missing manifest file: {rel}")
            actual = hashlib.sha256(target.read_bytes()).hexdigest()
            self.assertEqual(actual, want, f"SHA-256 mismatch for {rel}")

    def test_self_test_and_negative_controls(self) -> None:
        res = subprocess.run(
            [sys.executable, "-B", str(PACKET_DIR / "rebuild.py"), "--self-test"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0, msg=res.stdout + res.stderr)
        self.assertIn("SELF-TEST PASS: 9/9 FDEs (2748 B = 2494 B first-party + 254 B dep", res.stdout)

        doc = json.loads((PACKET_DIR / "records.json").read_text(encoding="utf-8"))
        summary = doc["summary"]
        self.assertEqual(summary["fdes"], 9)
        self.assertEqual(summary["first_party_fdes"], 7)
        self.assertEqual(summary["dependency_fdes"], 2)
        self.assertEqual(summary["total_bytes"], 2748)
        self.assertEqual(summary["first_party_bytes"], 2494)
        self.assertEqual(summary["dependency_bytes"], 254)
        self.assertEqual(summary["equal_non_relocation_bytes"], summary["non_relocation_bytes"])
        self.assertTrue(summary["all_relocation_qualified"])
        self.assertTrue(all(summary["call_graph_proofs"].values()))
        neg = summary["negative_controls"]
        self.assertTrue(neg["bitflips_ok"])
        self.assertTrue(neg["shifts_ok"])
        self.assertTrue(neg["truncations_ok"])

    def test_staged_byte_progress_coverage(self) -> None:
        doc = json.loads((PACKET_DIR / "records.json").read_text(encoding="utf-8"))
        bodies_sha = hashlib.sha256((PACKET_DIR / "bodies.bin").read_bytes()).hexdigest()
        records_sha = hashlib.sha256((PACKET_DIR / "records.json").read_bytes()).hexdigest()

        base_reg = bp.load_registry(REPO_ROOT)
        comps = json.loads((REPO_ROOT / "research/components.json").read_text(encoding="utf-8"))["components"]
        packet_rel = "research/work-items/RE-012-i3911-stream-connect-and-drops"
        existing_ids = {w["id"] for w in base_reg["windows"]}
        new_ids = {r["id"] for r in doc["records"]}

        if not new_ids.issubset(existing_ids):
            base_reg["evidence_sha256"][f"{packet_rel}/bodies.bin"] = bodies_sha
            base_reg["evidence_sha256"][f"{packet_rel}/records.json"] = records_sha
            staged_spans = {(r["start"], r["end"]) for r in doc["records"] if r["id"] not in existing_ids}
            base_reg["windows"] = [
                w
                for w in base_reg["windows"]
                if not (
                    w.get("target") == "node115"
                    and (w.get("start"), w.get("end")) in staged_spans
                    and w["id"] not in new_ids
                )
            ]
            for idx, r in enumerate(doc["records"]):
                if r["id"] in existing_ids:
                    continue
                win = {
                    "id": r["id"],
                    "label": r["label"],
                    "component": r["component"],
                    "target": "node115",
                    "start": r["start"],
                    "end": r["end"],
                    "target_body_sha256": r["target_body_sha256"],
                    "source": {
                        "path": f"{packet_rel}/bodies.bin",
                        "encoding": "binary",
                        "offset": r["source_offset"],
                        "length": r["length"],
                        "body_sha256": r["source_body_sha256"],
                    },
                    "source_kind": r["source_kind"],
                    "boundary_basis": (
                        "Exact node #115 .text FDE matched by rustc 1.95.0 -C opt-level=3 "
                        "-C overflow-checks=yes -C lto=thin offline rebuild"
                    ),
                    "evidence": f"{packet_rel}/records.json",
                    "relocations": {
                        "path": f"{packet_rel}/records.json",
                        "pointer": ["records", idx, "relocations"],
                    },
                }
                if r["dependency"] is not None:
                    win["dependency"] = r["dependency"]
                base_reg["windows"].append(win)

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
            self.assertTrue(row["relocation_qualified"], f"Failed qualification: {r['id']}")
            self.assertEqual(row["non_relocation_difference_offsets"], [])
            self.assertEqual(row["bytes"], r["length"])


if __name__ == "__main__":
    unittest.main()
