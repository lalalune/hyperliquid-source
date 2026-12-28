"""Targeted verification tests for RE-011-i3922-lock-scoped-rpc-handlers (Refs #3922)."""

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
PACKET_DIR = REPO_ROOT / "research" / "work-items" / "RE-011-i3922-lock-scoped-rpc-handlers"

sys.path.insert(0, str(REPO_ROOT / "tools"))
from byte_progress import load_coverage  # noqa: E402
from verify_packets import parse_manifest  # noqa: E402


class TestEvmRpcI3922LockScopedRpcHandlers115(unittest.TestCase):
    def test_manifest_hashes_and_parser(self) -> None:
        manifest = PACKET_DIR / "MANIFEST.sha256"
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-011-i3922-lock-scoped-rpc-handlers/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'build.sh', 'driver_crate/evm_rpc/src/evm_rpc.rs', 'driver_crate/main.rs', 'licenses.json', 'offline.log', 'rate_crate/count.rs', 'rate_crate/lib.rs', 'rate_crate/limited_display.rs', 'rate_crate/lock_id.rs', 'records.json', 'verify.py'])
        self.assertTrue(manifest.is_file())
        entries = parse_manifest(manifest)
        self.assertGreaterEqual(len(entries), 12)
        for expected_sha, rel_path in entries:
            full = PACKET_DIR / rel_path
            self.assertTrue(full.is_file(), f"missing manifest file: {rel_path}")
            actual_sha = hashlib.sha256(full.read_bytes()).hexdigest()
            self.assertEqual(actual_sha, expected_sha, f"sha256 mismatch: {rel_path}")

    def test_verify_script_self_test(self) -> None:
        res = subprocess.run(
            [sys.executable, str(PACKET_DIR / "verify.py"), "--self-test"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(res.returncode, 0, f"stderr:\n{res.stderr}\nstdout:\n{res.stdout}")
        self.assertIn("PASS (SELF-TEST): 9/9 first-party evm-rpc lock-scoped handlers", res.stdout)
        self.assertIn("21432 B", res.stdout)
        self.assertIn("720 relocs (72 GOTTPOFF IE->LE)", res.stdout)
        self.assertIn("0 non-reloc diffs", res.stdout)

    def test_records_schema_and_pure_first_party_attribution(self) -> None:
        rec = json.loads((PACKET_DIR / "records.json").read_text(encoding="utf-8"))
        self.assertEqual(
            rec["target_sha256"],
            "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301",
        )
        s = rec["summary"]
        self.assertEqual(s["windows"], 9)
        self.assertEqual(s["total_bytes"], 21432)
        self.assertEqual(s["raw_equal_bytes"], 18404)
        self.assertEqual(s["relocations"], 720)
        self.assertEqual(s["relaxed_sites"], 72)
        self.assertEqual(s["relocation_qualified_windows"], 9)
        self.assertEqual(s["non_relocation_diffs"], 0)
        self.assertEqual(len(rec["records"]), 9)
        for r in rec["records"]:
            self.assertEqual(r["component"], "evm-rpc")
            self.assertEqual(r["attribution"], "first_party_logic")
            self.assertTrue(r["relocation_qualified"])
            self.assertEqual(r["non_relocation_difference_offsets"], [])
            self.assertEqual(r["relaxed_sites"], 8)
            self.assertNotIn("drop_in_place", r["symbol"])
            self.assertNotIn("_ZN4core", r["symbol"])
            self.assertNotIn("_ZN5alloc", r["symbol"])
            self.assertNotIn("_ZN3std", r["symbol"])

    def test_licenses_permissive(self) -> None:
        lic = json.loads((PACKET_DIR / "licenses.json").read_text(encoding="utf-8"))
        crates = lic["external_crates"]
        self.assertEqual(len(crates), 17)
        for c in crates:
            self.assertIn("MIT", c["license"])

    def test_staged_byte_progress_coverage(self) -> None:
        components = json.loads(
            (REPO_ROOT / "research" / "components.json").read_text(encoding="utf-8")
        )["components"]
        bw = _load_sharded_registry(REPO_ROOT)
        rec = json.loads((PACKET_DIR / "records.json").read_text(encoding="utf-8"))
        bodies_rel = "research/work-items/RE-011-i3922-lock-scoped-rpc-handlers/bodies.bin"
        records_rel = "research/work-items/RE-011-i3922-lock-scoped-rpc-handlers/records.json"
        bw["evidence_sha256"][bodies_rel] = hashlib.sha256(
            (PACKET_DIR / "bodies.bin").read_bytes()
        ).hexdigest()
        bw["evidence_sha256"][records_rel] = hashlib.sha256(
            (PACKET_DIR / "records.json").read_bytes()
        ).hexdigest()
        existing_ids = {w["id"] for w in bw["windows"]}
        added = 0
        for idx, r in enumerate(rec["records"]):
            if r["id"] not in existing_ids:
                bw["windows"].append(
                    {
                        "id": r["id"],
                        "label": f"evm-rpc {r['label']}",
                        "component": "evm-rpc",
                        "target": "node115",
                        "start": r["start"],
                        "end": r["end"],
                        "target_body_sha256": r["target_body_sha256"],
                        "source": {
                            "path": bodies_rel,
                            "encoding": "binary",
                            "offset": r["source_offset"],
                            "length": r["size"],
                            "body_sha256": r["source_body_sha256"],
                        },
                        "source_kind": "first-party clean-room rebuild",
                        "boundary_basis": "Exact node #115 .text FDE matched by rustc 1.95.0 ThinLTO rebuild with checked GOTTPOFF IE->LE relaxations",
                        "evidence": records_rel,
                        "relocations": {
                            "path": records_rel,
                            "pointer": ["records", idx, "relocations"],
                        },
                    }
                )
                added += 1

        work_dir = REPO_ROOT / "work"
        work_dir.mkdir(exist_ok=True)
        with tempfile.TemporaryDirectory(dir=work_dir) as td:
            staged = Path(td) / "staged-byte-windows.json"
            staged.write_text(json.dumps(bw), encoding="utf-8")
            cov = load_coverage(REPO_ROOT, staged.relative_to(REPO_ROOT), components)
            evm_rpc = cov["components"]["evm-rpc"]
            self.assertGreaterEqual(evm_rpc["windows"], 21)
            self.assertGreaterEqual(evm_rpc["bytes"], 23740)
            self.assertEqual(evm_rpc["relocation_qualified_windows"], evm_rpc["windows"])
            self.assertIn(added, (0, 9))


if __name__ == "__main__":
    unittest.main()
