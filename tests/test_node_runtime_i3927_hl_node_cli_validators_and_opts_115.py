"""Verification tests for RE-012-i3927-hl-node-cli-validators-and-opts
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
PACKET_DIR = REPO_ROOT / "research/work-items/RE-012-i3927-hl-node-cli-validators-and-opts"
sys.path.insert(0, str(REPO_ROOT / "tools"))
import byte_progress as bp  # noqa: E402
import verify_packets as vp  # noqa: E402


class TestNodeRuntimeI3927HlNodeCliValidatorsAndOpts115(unittest.TestCase):
    def test_manifest_integrity(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-i3927-hl-node-cli-validators-and-opts/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'driver.rs', 'hl_deps.rs', 'jem_shim.rs', 'node_lib.rs', 'offline.log', 'rebuild.py', 'records.json'])
        manifest = PACKET_DIR / "MANIFEST.sha256"
        rows = vp.parse_manifest(manifest)
        self.assertGreaterEqual(len(rows), 8)
        for want, rel in rows:
            target = PACKET_DIR / rel
            self.assertTrue(target.is_file(), f"Missing manifest file: {rel}")
            actual = hashlib.sha256(target.read_bytes()).hexdigest()
            self.assertEqual(actual, want, f"SHA-256 mismatch for {rel}")

    def test_live_rebuild_matches_committed_evidence_and_controls(self) -> None:
        res = subprocess.run(
            [sys.executable, "-B", str(PACKET_DIR / "rebuild.py"), "--self-test"],
            cwd=str(REPO_ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0, msg=res.stdout + res.stderr)
        self.assertIn("SELF-TEST PASS", res.stdout)
        records = json.loads((PACKET_DIR / "records.json").read_text(encoding="utf-8"))
        self.assertEqual(records["summary"]["fdes"], 9)
        self.assertEqual(records["summary"]["total_bytes"], 3301)
        self.assertEqual(records["summary"]["relocation_count"], 119)
        self.assertTrue(records["summary"]["all_relocation_qualified"])
        self.assertEqual(
            records["summary"]["equal_non_relocation_bytes"],
            records["summary"]["non_relocation_bytes"],
        )
        for name, passed in records["summary"]["negative_controls"].items():
            self.assertTrue(passed, f"Negative control failed: {name}")

    def test_staged_byte_progress_coverage(self) -> None:
        records = json.loads((PACKET_DIR / "records.json").read_text(encoding="utf-8"))
        bodies_path = PACKET_DIR / "bodies.bin"
        records_path = PACKET_DIR / "records.json"
        bodies_sha = hashlib.sha256(bodies_path.read_bytes()).hexdigest()
        records_sha = hashlib.sha256(records_path.read_bytes()).hexdigest()

        base_reg = _load_sharded_registry(REPO_ROOT)
        comps = json.loads((REPO_ROOT / "research/components.json").read_text(encoding="utf-8"))["components"]

        packet_rel = "research/work-items/RE-012-i3927-hl-node-cli-validators-and-opts"
        new_ids = {r["id"] for r in records["records"]}
        existing_ids = {w["id"] for w in base_reg["windows"]}

        if not new_ids.issubset(existing_ids):
            base_reg["evidence_sha256"][f"{packet_rel}/bodies.bin"] = bodies_sha
            base_reg["evidence_sha256"][f"{packet_rel}/records.json"] = records_sha
            for idx, r in enumerate(records["records"]):
                if r["id"] in existing_ids:
                    continue
                base_reg["windows"].append(
                    {
                        "id": r["id"],
                        "label": r["label"],
                        "component": "node-runtime",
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
                        "source_kind": "first-party clean-room rebuild",
                        "boundary_basis": (
                            "Exact node #115 .text FDE matched by rustc 1.95.0 -C opt-level=3 "
                            "-C overflow-checks=yes -C codegen-units=16 -C relocation-model=pie "
                            "-C lto=thin first-party clean-room rebuild"
                        ),
                        "evidence": f"{packet_rel}/records.json",
                        "relocations": {
                            "path": f"{packet_rel}/records.json",
                            "pointer": ["records", idx, "relocations"],
                        },
                    }
                )

        staged_dir = REPO_ROOT / "work/i3927"
        staged_dir.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".json", dir=staged_dir, delete=True, encoding="utf-8"
        ) as tmp:
            json.dump(base_reg, tmp)
            tmp.flush()
            rel_tmp = Path(tmp.name).relative_to(REPO_ROOT)
            cov = bp.load_coverage(REPO_ROOT, str(rel_tmp), comps)

        by_id = {w["id"]: w for w in cov["windows"]}
        for r in records["records"]:
            row = by_id[r["id"]]
            self.assertTrue(row["relocation_qualified"], f"Window failed qualification: {r['id']}")
            self.assertEqual(row["non_relocation_difference_offsets"], [])
            self.assertEqual(row["bytes"], r["length"])


if __name__ == "__main__":
    unittest.main()
