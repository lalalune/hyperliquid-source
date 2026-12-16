"""Targeted verification tests for RE-011-i3922-async-rpc-polls (Refs #3922)."""

from __future__ import annotations
import os

import hashlib
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
PACKET_DIR = REPO_ROOT / "research" / "work-items" / "RE-011-i3922-async-rpc-polls"
DELTA_PATH = REPO_ROOT / "work" / "i3922" / "delta-batch1-async-rpc-polls.json"

sys.path.insert(0, str(REPO_ROOT / "tools"))
from byte_progress import load_coverage  # noqa: E402
from verify_packets import parse_manifest  # noqa: E402


class TestEvmRpcI3922AsyncRpcPolls115(unittest.TestCase):
    def test_manifest_hashes_and_parser(self) -> None:
        manifest = PACKET_DIR / "MANIFEST.sha256"
        self.assertTrue(manifest.is_file())
        entries = parse_manifest(manifest)
        self.assertGreaterEqual(len(entries), 10)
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
        self.assertIn("PASS (SELF-TEST): 6/6 first-party evm-rpc async poll FDEs", res.stdout)
        self.assertIn("7536 B", res.stdout)
        self.assertIn("0 non-reloc diffs", res.stdout)
        self.assertIn("10/10 Location anchors", res.stdout)
        self.assertIn("5/5 negative controls rejected", res.stdout)

    def test_records_schema_and_pure_first_party_attribution(self) -> None:
        rec = json.loads((PACKET_DIR / "records.json").read_text(encoding="utf-8"))
        self.assertEqual(
            rec["target_sha256"],
            "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301",
        )
        s = rec["summary"]
        self.assertEqual(s["windows"], 6)
        self.assertEqual(s["total_bytes"], 7536)
        self.assertEqual(s["raw_equal_bytes"], 6972)
        self.assertEqual(s["relocation_qualified_windows"], 6)
        self.assertEqual(s["relaxed_sites"], 0)
        self.assertEqual(s["location_anchors"], 10)
        self.assertEqual(len(rec["locations"]), 10)
        self.assertEqual(len(rec["records"]), 6)
        for r in rec["records"]:
            self.assertEqual(r["component"], "evm-rpc")
            self.assertEqual(r["attribution"], "first_party_logic")
            self.assertTrue(r["relocation_qualified"])
            self.assertEqual(r["non_relocation_difference_offsets"], [])
            self.assertNotIn("drop_in_place", r["symbol"])
            self.assertNotIn("_ZN4core", r["symbol"])
            self.assertNotIn("_ZN5alloc", r["symbol"])
            self.assertNotIn("_ZN3std", r["symbol"])

    def test_licenses_permissive(self) -> None:
        lic = json.loads((PACKET_DIR / "licenses.json").read_text(encoding="utf-8"))
        crates = lic["external_crates"]
        self.assertEqual(len(crates), 6)
        for c in crates:
            self.assertEqual(c["license"], "MIT OR Apache-2.0")

    def test_staged_byte_progress_coverage(self) -> None:
        components = json.loads(
            (REPO_ROOT / "research" / "components.json").read_text(encoding="utf-8")
        )["components"]
        bw = json.loads(
            (REPO_ROOT / "research" / "byte-windows.json").read_text(encoding="utf-8")
        )
        rec = json.loads((PACKET_DIR / "records.json").read_text(encoding="utf-8"))
        bodies_rel = "research/work-items/RE-011-i3922-async-rpc-polls/bodies.bin"
        records_rel = "research/work-items/RE-011-i3922-async-rpc-polls/records.json"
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
                        "boundary_basis": "Exact node #115 .text FDE matched by rustc 1.95.0 ThinLTO rebuild",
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
            self.assertGreaterEqual(evm_rpc["windows"], 18)
            self.assertGreaterEqual(evm_rpc["bytes"], 9844)
            self.assertEqual(evm_rpc["relocation_qualified_windows"], evm_rpc["windows"])
            self.assertIn(added, (0, 6))



class EvmRpcI3922AsyncRpcPolls115ExactShapeTests(unittest.TestCase):
    def test_inexact_inputs_refused(self):
        import importlib.util
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        __import__('sys').path.insert(0, os.path.join(root, 'tools'))
        spec = importlib.util.spec_from_file_location(
            'tool_exact', os.path.join(root, 'research', 'work-items', 'RE-011-i3922-async-rpc-polls', 'verify.py'))
        tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(tool)
        class _B(bytes):
            pass
        class _L(list):
            pass
        class _S(str):
            pass
        tool._exact_tables()
        with self.assertRaises(ValueError):
            tool.sha256_bytes(_B(b'x'))
        with self.assertRaises(ValueError):
            tool.check_no_overlaps(_L([]))
        with self.assertRaises(ValueError):
            tool._assert_first_party_symbol(_S('mybin__rpc_x'))
        self.assertEqual(len(tool.sha256_bytes(b'x')), 64)



if __name__ == "__main__":
    unittest.main()
