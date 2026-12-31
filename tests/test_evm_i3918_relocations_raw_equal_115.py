"""Verification tests for RE-011-i3918-evm-relocations-raw-equal (issue #3918, component evm)."""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

def _load_sharded_registry(root_path, reg_path="research/byte-windows.json"):
    import sys as _sys
    from pathlib import Path as _Path
    _root = _Path(root_path).resolve()
    _tools = str(_root / "tools")
    if _tools not in _sys.path:
        _sys.path.insert(0, _tools)
    import byte_progress as _bp
    return _bp.load_registry(_root, reg_path)


REPO_ROOT = Path(__file__).resolve().parents[1]
PACKET_DIR = REPO_ROOT / "research/work-items/RE-011-i3918-evm-relocations-raw-equal"
sys.path.insert(0, str(REPO_ROOT / "tools"))
import byte_progress as bp  # noqa: E402
import verify_packets as vp  # noqa: E402


class TestEvmRelocationsRawEqual115(unittest.TestCase):
    def test_manifest_integrity(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-011-i3918-evm-relocations-raw-equal/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'comparison.json', 'offline.log', 'placed.bin', 'previous.json', 'rebuild.py'])
        manifest = PACKET_DIR / "MANIFEST.sha256"
        rows = vp.parse_manifest(manifest)
        self.assertGreaterEqual(len(rows), 6)
        for want, rel in rows:
            target = PACKET_DIR / rel
            self.assertTrue(target.is_file(), f"Missing manifest file: {rel}")
            actual = hashlib.sha256(target.read_bytes()).hexdigest()
            self.assertEqual(actual, want, f"SHA-256 mismatch for {rel}")

    def test_blind_placement_check_and_controls(self) -> None:
        res = subprocess.run(
            [sys.executable, "-B", str(PACKET_DIR / "rebuild.py"), "--check"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0, msg=res.stdout + res.stderr)
        self.assertIn("CHECK PASS", res.stdout)
        comp = json.loads((PACKET_DIR / "comparison.json").read_text(encoding="utf-8"))
        sm = comp["summary"]
        self.assertEqual(sm["windows_upgraded"], 84)
        self.assertEqual(sm["newly_raw_equal_windows"], 84)
        self.assertEqual(sm["total_bytes"], 10805)
        self.assertEqual(sm["relocations_placed"], 150)
        self.assertEqual(sm["remaining_relocations"], 0)
        self.assertEqual(sm["controls"]["reversibility_verified"], 84)
        self.assertEqual(sm["controls"]["plus8_shift_rejected"], 150)
        self.assertEqual(sm["controls"]["plus4_jt_shift_rejected"], 8)
        self.assertEqual(sm["controls"]["bitflip_rejected"], 84)

    def test_staged_byte_progress_coverage(self) -> None:
        comp = json.loads((PACKET_DIR / "comparison.json").read_text(encoding="utf-8"))
        prev = json.loads((PACKET_DIR / "previous.json").read_text(encoding="utf-8"))
        prev_by_id = {w["id"]: w for w in prev["windows"]}

        placed_sha = hashlib.sha256((PACKET_DIR / "placed.bin").read_bytes()).hexdigest()
        comp_sha = hashlib.sha256((PACKET_DIR / "comparison.json").read_bytes()).hexdigest()
        packet_rel = "research/work-items/RE-011-i3918-evm-relocations-raw-equal"

        base_reg = _load_sharded_registry(REPO_ROOT)
        comps = json.loads((REPO_ROOT / "research/components.json").read_text(encoding="utf-8"))["components"]

        base_reg["evidence_sha256"][f"{packet_rel}/placed.bin"] = placed_sha
        base_reg["evidence_sha256"][f"{packet_rel}/comparison.json"] = comp_sha

        upserts = {}
        for r in comp["records"]:
            base_w = prev_by_id[r["id"]]
            upserts[r["id"]] = {
                "id": base_w["id"],
                "label": base_w["label"],
                "component": "evm",
                "target": "node115",
                "start": base_w["start"],
                "end": base_w["end"],
                "target_body_sha256": base_w["target_body_sha256"],
                "source": {
                    "path": f"{packet_rel}/placed.bin",
                    "encoding": "binary",
                    "offset": r["placed_offset"],
                    "length": r["length"],
                    "body_sha256": r["placed_body_sha256"],
                },
                "source_kind": base_w["source_kind"],
                "boundary_basis": base_w["boundary_basis"],
                "evidence": f"{packet_rel}/comparison.json",
                "relocations": None,
                "prior_candidate": base_w,
            }

        replaced = 0
        for i, w in enumerate(base_reg["windows"]):
            if w["id"] in upserts:
                base_reg["windows"][i] = upserts[w["id"]]
                replaced += 1
        self.assertEqual(replaced, 84)

        staged_dir = REPO_ROOT / "work/i3918"
        staged_dir.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".json", dir=staged_dir, delete=True, encoding="utf-8"
        ) as tmp:
            json.dump(base_reg, tmp)
            tmp.flush()
            rel_tmp = Path(tmp.name).relative_to(REPO_ROOT)
            cov = bp.load_coverage(REPO_ROOT, str(rel_tmp), comps)

        self.assertGreaterEqual(cov["components"]["evm"]["raw_equal_windows"], 84)
        by_id = {w["id"]: w for w in cov["windows"]}
        for r in comp["records"]:
            row = by_id[r["id"]]
            self.assertTrue(row["raw_equal"], f"Window not raw-equal: {r['id']}")
            self.assertEqual(row["relocation_bytes"], 0)
            self.assertEqual(row["bytes"], r["length"])


if __name__ == "__main__":
    unittest.main()
