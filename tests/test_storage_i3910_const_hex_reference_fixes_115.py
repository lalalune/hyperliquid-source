"""Tests for RE-009-i3910-storage-const-hex-reference-fixes (Node #115)."""
from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research" / "work-items" / "RE-009-i3910-storage-const-hex-reference-fixes"
REF_CHECK = ROOT / "research" / "work-items" / "RE-009-i3910-storage-reference-check"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

sys.path[:0] = [str(ROOT / "tools"), str(REF_CHECK)]
import refs  # noqa: E402
import verify_packets  # noqa: E402

_spec = importlib.util.spec_from_file_location("const_hex_ref_fixes_verify", PACKET / "verify.py")
assert _spec is not None and _spec.loader is not None
pkt_verify = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(pkt_verify)


class TestStorageConstHexReferenceFixes115(unittest.TestCase):
    def test_manifest_and_static_records_against_node115(self) -> None:
        manifest = PACKET / "MANIFEST.sha256"
        self.assertTrue(manifest.is_file(), "MANIFEST.sha256 missing")
        entries = verify_packets.parse_manifest(manifest)
        self.assertEqual({rel.strip() for _, rel in entries}, {'README.md', 'bodies.bin', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/base/Cargo.toml', 'harness/base/src/lib.rs', 'harness/base/src/metrics.rs', 'harness/base/src/records.rs', 'harness/code_probe/Cargo.toml', 'harness/code_probe/src/main.rs', 'harness/frame_probe/Cargo.toml', 'harness/frame_probe/src/main.rs', 'offline.log', 'records.json', 'verify.py'})
        for digest, rel in entries:
            p = PACKET / rel
            self.assertTrue(p.is_file(), f"manifest entry missing: {rel}")
            self.assertEqual(pkt_verify.sha256_file(p), digest, f"manifest digest mismatch: {rel}")

        payload = json.loads((PACKET / "records.json").read_text(encoding="utf-8"))
        bodies = (PACKET / "bodies.bin").read_bytes()
        target = refs.Target()
        pkt_verify.verify_records_against_target(payload, bodies, target)

        self.assertEqual(payload["target_sha256"], TARGET_SHA256)
        s = payload["summary"]
        self.assertEqual(s["windows"], 6)
        self.assertEqual(s["bytes"], 2795)
        self.assertEqual(s["total_fields"], 67)
        self.assertEqual(s["non_cell_refs"], 65)
        self.assertEqual(s["cell_refs"], 2)
        self.assertEqual(s["equal_refs"], 64)
        self.assertEqual(s["full_non_cell_windows"], 5)
        self.assertEqual(s["class_counts"].get("position", 0), 0)
        self.assertEqual(s["class_counts"].get("callees", 0), 0)
        self.assertEqual(s["class_counts"].get("other", 0), 1)

        by_va = {w["start"]: w for w in payload["windows"]}
        self.assertEqual(by_va[0x38DC850]["equal_refs"], 26)
        self.assertEqual(by_va[0x38DC850]["non_cell_refs"], 26)
        self.assertEqual(by_va[0x3916360]["equal_refs"], 11)
        self.assertEqual(by_va[0x3916360]["non_cell_refs"], 12)
        self.assertEqual(by_va[0x4592490]["equal_refs"], 11)
        self.assertEqual(by_va[0x3D3F240]["equal_refs"], 5)
        self.assertEqual(by_va[0x38F6C90]["equal_refs"], 5)
        self.assertEqual(by_va[0x43CD0E0]["equal_refs"], 6)

        # Verify const-hex 1.14.0 (0x4592490, 387 B) resolves as `code` in both callers.
        for caller_va, field_off in ((0x38DC850, 0x163), (0x3916360, 0x89)):
            fld = next(f for f in by_va[caller_va]["fields"] if f["offset"] == field_off)
            self.assertEqual(fld["to"], "0x4592490")
            self.assertEqual(fld["class"], "code")
            self.assertEqual(fld["compiled"]["size"], 387)

        # Monotone non-regression against live RE-009-i3910-storage-reference-check/records.json.
        live_ref = {
            int(r["start"], 16): r
            for r in json.loads((REF_CHECK / "records.json").read_text(encoding="utf-8"))
        }
        for va in (0x38DC850, 0x3916360):
            if va in live_ref:
                live_eq = sum(1 for f in live_ref[va]["fields"] if f["class"] in refs.SAME)
                self.assertGreaterEqual(
                    by_va[va]["equal_refs"],
                    live_eq,
                    f"regressed vs live reference-check on {va:#x}",
                )

        # All 4 byte/record mutation controls must be rejected.
        mut = pkt_verify.run_mutation_controls(payload, bodies, target)
        self.assertEqual(set(mut.keys()), {"byte_flip", "reloc_drop", "class_forgery", "dest_shift"})

    def test_forbid_unsafe_hygiene_and_no_path_leaks(self) -> None:
        for rel in (
            "harness/base/src/lib.rs",
            "harness/frame_probe/src/main.rs",
            "harness/code_probe/src/main.rs",
        ):
            txt = (PACKET / rel).read_text(encoding="utf-8")
            self.assertIn("#![forbid(unsafe_code)]", txt, f"missing forbid(unsafe_code) in {rel}")

        for p in PACKET.rglob("*"):
            self.assertNotIn("__pycache__", p.parts, f"__pycache__ committed: {p}")
            if p.is_file() and p.suffix in {".py", ".rs", ".toml", ".lock", ".md", ".json", ".log", ".sha256"}:
                content = p.read_text(encoding="utf-8")
                for forbidden in ("/home/shaw/", "/srv/work/", "/tmp/probe_"):
                    self.assertNotIn(forbidden, content, f"path leak {forbidden!r} in {p.relative_to(PACKET)}")

    def test_clean_offline_rebuild_rust_tests_and_compiled_controls(self) -> None:
        cmd = [sys.executable, "-B", str(PACKET / "verify.py"), "--check"]
        if os.environ.get("HL_DOUBLE_BUILD") == "1":
            cmd.append("--double-build")
        res = subprocess.run(cmd, capture_output=True, text=True, check=False)
        self.assertEqual(
            res.returncode,
            0,
            f"verify.py --check failed:\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}",
        )
        self.assertIn("CHECK OK: 6 windows (2795 B): 64/65 non-cell equal (+2 cell), 5/6 at 100%", res.stdout)
        self.assertIn("compiled_control[neg_const_hex_120]: REJECTED", res.stdout)
        self.assertIn("compiled_control[neg_line_stub]: REJECTED", res.stdout)


if __name__ == "__main__":
    unittest.main()
