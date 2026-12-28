"""Verification tests for RE-012-i3927-node-runtime-peer-relocations
(issue #3927, component node-runtime).
"""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
PACKET_DIR = REPO_ROOT / "research/work-items/RE-012-i3927-node-runtime-peer-relocations"
sys.path.insert(0, str(REPO_ROOT / "tools"))
import byte_progress as bp  # noqa: E402
import verify_packets as vp  # noqa: E402


class TestNodeRuntimeI3927PeerRelocations115(unittest.TestCase):
    def test_manifest_and_self_test(self) -> None:
        manifest = PACKET_DIR / "MANIFEST.sha256"
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-i3927-node-runtime-peer-relocations/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'comparison.json', 'offline.log', 'placed.bin', 'rebuild.py', 'rejected.bin'])
        rows = vp.parse_manifest(manifest)
        self.assertEqual(len(rows), 6)
        for want, rel in rows:
            target = PACKET_DIR / rel
            self.assertTrue(target.is_file(), f"Missing manifest file: {rel}")
            actual = hashlib.sha256(target.read_bytes()).hexdigest()
            self.assertEqual(actual, want, f"SHA-256 mismatch for {rel}")

        staged_dir = REPO_ROOT / "work/i3927"
        staged_dir.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile("w", suffix=".json", dir=staged_dir) as tmp:
            reg_flat = bp.load_registry(REPO_ROOT)
            reg_flat.pop("shards", None)
            json.dump(reg_flat, tmp)
            tmp.flush()
            res = subprocess.run(
                [sys.executable, "-B", str(PACKET_DIR / "rebuild.py"), "--self-test", "--registry", tmp.name],
                cwd=str(REPO_ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
        self.assertEqual(res.returncode, 0, msg=res.stdout + res.stderr)
        self.assertIn("PASS: 25 node-runtime windows upgraded (12 newly 100% raw-equal", res.stdout)

    def test_staged_byte_progress_coverage(self) -> None:
        comp = json.loads((PACKET_DIR / "comparison.json").read_text(encoding="utf-8"))
        placed_sha = hashlib.sha256((PACKET_DIR / "placed.bin").read_bytes()).hexdigest()
        comp_sha = hashlib.sha256((PACKET_DIR / "comparison.json").read_bytes()).hexdigest()

        reg = bp.load_registry(REPO_ROOT)
        reg.pop("shards", None)
        comps = json.loads((REPO_ROOT / "research/components.json").read_text(encoding="utf-8"))["components"]

        packet_rel = "research/work-items/RE-012-i3927-node-runtime-peer-relocations"
        placed_rel = f"{packet_rel}/placed.bin"
        comp_rel = f"{packet_rel}/comparison.json"

        reg["evidence_sha256"][placed_rel] = placed_sha
        reg["evidence_sha256"][comp_rel] = comp_sha

        by_id = {w["id"]: i for i, w in enumerate(reg["windows"])}
        for idx, rec in enumerate(comp["records"]):
            wid = rec["id"]
            self.assertIn(wid, by_id, f"Window not found in byte-windows.json: {wid}")
            existing = reg["windows"][by_id[wid]]
            prior = existing
            while prior.get("evidence") == comp_rel and isinstance(prior.get("prior_candidate"), dict):
                pc = prior["prior_candidate"]
                merged = {k: v for k, v in prior.items() if k != "prior_candidate"}
                merged.update(pc)
                prior = merged
            reg["windows"][by_id[wid]] = {
                "id": prior["id"],
                "label": prior["label"],
                "component": prior["component"],
                "target": prior["target"],
                "start": rec["start"],
                "end": rec["end"],
                "target_body_sha256": rec["target_body_sha256"],
                "source": {
                    "path": placed_rel,
                    "encoding": "binary",
                    "offset": rec["source_offset"],
                    "body_sha256": rec["placed_sha256"],
                },
                "source_kind": prior["source_kind"],
                "boundary_basis": prior["boundary_basis"],
                "evidence": comp_rel,
                "relocations": (
                    None
                    if rec["raw_equal"]
                    else {"path": comp_rel, "pointer": ["records", idx, "relocations"]}
                ),
                "prior_candidate": prior,
            }

        staged_dir = REPO_ROOT / "work/i3927"
        staged_dir.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".json", dir=staged_dir, delete=True, encoding="utf-8"
        ) as tmp:
            json.dump(reg, tmp)
            tmp.flush()
            rel_tmp = Path(tmp.name).relative_to(REPO_ROOT)
            cov = bp.load_coverage(REPO_ROOT, str(rel_tmp), comps)

        cov_by_id = {w["id"]: w for w in cov["windows"]}
        raw_eq_count = 0
        for rec in comp["records"]:
            row = cov_by_id[rec["id"]]
            self.assertTrue(row["relocation_qualified"], f"Failed qualification: {rec['id']}")
            self.assertEqual(row["non_relocation_difference_offsets"], [])
            if rec["raw_equal"]:
                self.assertTrue(row["raw_equal"], f"Expected raw-equal: {rec['id']}")
                raw_eq_count += 1
        self.assertEqual(raw_eq_count, 12)


if __name__ == "__main__":
    unittest.main()
