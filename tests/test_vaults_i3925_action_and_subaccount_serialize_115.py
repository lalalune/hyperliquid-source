"""Tests for RE-001-i3925-vaults-action-and-subaccount-serialize (node #115, #3925)."""
from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import tempfile
import time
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


ROOT = Path(__file__).resolve().parents[1]
PACKET_DIR = ROOT / "research/work-items/RE-001-i3925-vaults-action-and-subaccount-serialize"
BYTE_WINDOWS = ROOT / "research/byte-windows.json"

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress as bp
import verify_packets as vp


class VaultsI3925ActionAndSubAccountSerializeTests(unittest.TestCase):
    def test_manifest_and_forbid_unsafe(self) -> None:
        manifest_path = PACKET_DIR / "MANIFEST.sha256"
        entries = vp.parse_manifest(manifest_path)
        self.assertEqual({rel.strip().lstrip("*") for _, rel in entries}, {'bodies.bin', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/main.rs', 'offline.log', 'README.md', 'rebuild_check.py', 'records.json', 'register.py', 'relocation_destinations.json', 'verify.py'})
        for digest, rel in entries:
            p = PACKET_DIR / rel
            self.assertTrue(p.is_file(), f"Missing manifest file: {rel}")
            actual = hashlib.sha256(p.read_bytes()).hexdigest()
            self.assertEqual(actual, digest, f"SHA-256 mismatch for {rel}")

        src = (PACKET_DIR / "harness/src/main.rs").read_text()
        self.assertIn("#![forbid(unsafe_code)]", src)

    def test_verify_self_test_and_negative_controls(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(PACKET_DIR / "verify.py"), "--self-test"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn("VERIFIED RE-001-i3925-vaults-action-and-subaccount-serialize: 22/22 vaults FDEs", proc.stdout)
        self.assertIn("8,330 B total", proc.stdout)
        self.assertIn("0 non-reloc diffs", proc.stdout)
        self.assertIn("'bit_flips_rejected': 22", proc.stdout)
        self.assertIn("'truncations_rejected': 22", proc.stdout)
        self.assertIn("'reloc_shifts_rejected': 22", proc.stdout)
        self.assertIn("'decoys_rejected': 2", proc.stdout)

    def test_staged_byte_progress_load_coverage(self) -> None:
        rec_bytes = (PACKET_DIR / "records.json").read_bytes()
        rec_sha = hashlib.sha256(rec_bytes).hexdigest()
        payload = json.loads(rec_bytes)
        records = payload["records"]
        self.assertEqual(len(records), 22)
        self.assertEqual(sum(r["size"] for r in records), 8330)

        for _ in range(10):
            try:
                bw = _load_sharded_registry(ROOT, BYTE_WINDOWS)
                break
            except Exception:
                time.sleep(0.3)

        rel_bodies = "research/work-items/RE-001-i3925-vaults-action-and-subaccount-serialize/bodies.bin"
        rel_records = "research/work-items/RE-001-i3925-vaults-action-and-subaccount-serialize/records.json"
        rec_ids = {r["id"] for r in records}
        rec_spans = [(r["start"], r["end"]) for r in records]
        bw["windows"] = [
            w for w in bw["windows"]
            if w["id"] in rec_ids or not any(w["start"] < ne and ns < w["end"] for ns, ne in rec_spans)
        ]
        by_id = {w["id"]: i for i, w in enumerate(bw["windows"])}
        for idx, rec in enumerate(records):
            self.assertTrue(rec["id"].startswith("node115-fp-"), f"Bad ID prefix: {rec['id']}")
            win = {
                "id": rec["id"],
                "label": rec["label"],
                "component": "vaults",
                "target": "node115",
                "start": rec["start"],
                "end": rec["end"],
                "target_body_sha256": rec["target_body_sha256"],
                "source": {
                    "path": rel_bodies,
                    "encoding": "binary",
                    "offset": rec["body_offset"],
                    "body_sha256": rec["body_sha256"],
                },
                "source_kind": "first-party clean-room rebuild",
                "boundary_basis": (
                    "Exact node #115 .text FDE matched by rustc 1.95.0 ThinLTO + tikv-jemallocator "
                    "serde::Serialize clean-room rebuild (rodata/CGU anchored, Refs #3925)"
                ),
                "evidence": rel_records,
                "relocations": {
                    "path": rel_records,
                    "pointer": ["records", idx, "relocations"],
                },
            }
            if win["id"] in by_id:
                bw["windows"][by_id[win["id"]]] = win
            else:
                bw["windows"].append(win)
        bw.setdefault("evidence_sha256", {})[rel_records] = rec_sha
        bw["evidence_sha256"][rel_bodies] = hashlib.sha256((PACKET_DIR / "bodies.bin").read_bytes()).hexdigest()

        comps = json.loads((ROOT / "research/components.json").read_text())["components"]
        stage_dir = ROOT / "work/i3925"
        stage_dir.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile("w", suffix=".json", dir=stage_dir, delete=False) as tf:
            json.dump(bw, tf)
            staged = Path(tf.name)
        try:
            cov = bp.load_coverage(ROOT, str(staged.relative_to(ROOT)), comps)
        finally:
            staged.unlink(missing_ok=True)

        vc = cov["components"]["vaults"]
        self.assertGreaterEqual(vc["windows"], 151)
        self.assertGreaterEqual(vc["bytes"], 36136)
        self.assertEqual(vc["relocation_qualified_windows"], vc["windows"])


if __name__ == "__main__":
    unittest.main()
