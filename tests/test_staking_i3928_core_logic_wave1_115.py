"""Tests for node #115 staking core business-logic Wave 1 byte matches (Refs #3928)."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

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
PACKET_DIR = ROOT / "research" / "work-items" / "RE-001-i3928-core-logic-wave1"
PACKET_REL = PACKET_DIR.relative_to(ROOT).as_posix()

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402
import verify_packets  # noqa: E402


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


class StakingCoreLogicWave1Test(unittest.TestCase):
    def test_manifest_and_forbid_unsafe(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-i3928-core-logic-wave1/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'adm_logic.rs', 'adm_stubs.rs', 'bodies.bin', 'dh_logic.rs', 'dh_stubs.rs', 'profile_harness/Cargo.lock', 'profile_harness/Cargo.toml', 'profile_harness/base_stub/Cargo.toml', 'profile_harness/base_stub/src/lib.rs', 'profile_harness/l1_stub/Cargo.toml', 'profile_harness/l1_stub/src/lib.rs', 'profile_harness/main_stub/Cargo.toml', 'profile_harness/main_stub/src/main.rs', 'records.json', 'verify.py', 'wq_drain.rs'])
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
            [sys.executable, str(PACKET_DIR / "verify.py"), "--self-test"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
        self.assertIn("PASS: 4/4 staking Wave 1 FDEs verified", proc.stdout)
        self.assertIn("1727 B total", proc.stdout)
        self.assertIn("non_reloc_diffs=0", proc.stdout)
        self.assertIn("negative_controls=6/6", proc.stdout)

    def test_staged_byte_progress_coverage_zero_overlaps(self) -> None:
        doc = json.loads((PACKET_DIR / "records.json").read_text(encoding="utf-8"))
        records = doc["records"]
        self.assertEqual(len(records), 4)
        self.assertEqual(doc["summary"]["bytes"], 1727)
        self.assertEqual(doc["summary"]["relocation_qualified_windows"], 4)
        self.assertEqual(doc["summary"]["non_relocation_diffs"], 0)

        bw = _load_sharded_registry(ROOT)
        existing_ids = {w["id"] for w in bw["windows"]}
        components = json.loads((ROOT / "research" / "components.json").read_text(encoding="utf-8"))["components"]

        # Merge Wave 1 windows if not yet merged into byte-windows.json
        bw["evidence_sha256"][f"{PACKET_REL}/bodies.bin"] = _sha256(PACKET_DIR / "bodies.bin")
        bw["evidence_sha256"][f"{PACKET_REL}/records.json"] = _sha256(PACKET_DIR / "records.json")
        for idx, r in enumerate(records):
            if r["id"] in existing_ids:
                continue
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


if __name__ == "__main__":
    unittest.main()
