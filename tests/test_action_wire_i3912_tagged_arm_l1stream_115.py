#!/usr/bin/env python3
"""Regression tests for RE-005-i3912-tagged-arm-l1stream (issue #3912, node #115)."""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
from replaced_rows import unfilled  # noqa: E402
PACKET = ROOT / "research/work-items/RE-005-i3912-tagged-arm-l1stream"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


class TestActionWireI3912TaggedArmL1Stream115(unittest.TestCase):
    def test_manifest_and_clean_source(self) -> None:
        self.assertFalse((PACKET / "__pycache__").exists())
        driver = (PACKET / "driver.rs").read_text(encoding="utf-8")
        self.assertIn("#![forbid(unsafe_code)]", driver)
        self.assertNotIn("unsafe {", driver)

        manifest_lines = [
            line.strip()
            for line in (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        self.assertEqual({line.split("  ", 1)[1] for line in manifest_lines}, {'README.md', 'build.sh', 'driver.rs', 'offline.log', 'rebuilt.bin', 'records.json', 'verify.py'})
        for line in manifest_lines:
            want, rel = line.split("  ", 1)
            got = hashlib.sha256((PACKET / rel).read_bytes()).hexdigest()
            self.assertEqual(got, want, f"MANIFEST mismatch for {rel}")

    def test_verify_self_test_and_records(self) -> None:
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
        proc = subprocess.run(
            [sys.executable, str(PACKET / "verify.py"), "--self-test"],
            cwd=ROOT,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("PASS: 1/1 FDEs relocation-qualified (284 B total", proc.stdout)
        self.assertIn("7 +8B relocation shifts", proc.stdout)
        self.assertIn("1 extent truncations", proc.stdout)
        self.assertIn("1 rodata literal mutations", proc.stdout)

        doc = json.loads((PACKET / "records.json").read_bytes())
        self.assertEqual(doc["target_sha256"], TARGET_SHA256)
        self.assertEqual(doc["component"], "action-wire")
        sm = doc["summary"]
        self.assertEqual(sm["fdes"], 1)
        self.assertEqual(sm["total_bytes"], 284)
        self.assertEqual(sm["relocation_qualified_fdes"], 1)
        self.assertEqual(sm["total_relocations"], 7)
        self.assertEqual(sm["non_relocation_bytes"], sm["equal_non_relocation_bytes"])
        rec = doc["records"][0]
        self.assertEqual([c["literal_ascii"] for c in rec["caller_literals"]], ["Action", "ValidatorL1Stream", "type", "validatorL1Stream"])
        self.assertEqual(rec["caller_sites"], [{"site_va": "0x36b349f", "target_va": "0x36ab7f0"}])

        # Cross-check against research/byte-windows.json once synced on main
        bw = json.loads((ROOT / "research/byte-windows.json").read_bytes())
        by_id = {w["id"]: w for w in bw["windows"]}
        present = [r for r in doc["records"] if r["id"] in by_id]
        if present:
            self.assertEqual(len(present), 1)
            rec_rel = str((PACKET / "records.json").relative_to(ROOT))
            bin_rel = str((PACKET / "rebuilt.bin").relative_to(ROOT))
            self.assertEqual(
                bw["evidence_sha256"][rec_rel],
                hashlib.sha256((PACKET / "records.json").read_bytes()).hexdigest(),
            )
            self.assertEqual(
                bw["evidence_sha256"][bin_rel],
                hashlib.sha256((PACKET / "rebuilt.bin").read_bytes()).hexdigest(),
            )
            for r in doc["records"]:
                w = unfilled(by_id[r["id"]])
                self.assertEqual(w["component"], "action-wire")
                self.assertNotIn("dependency", w)
                self.assertEqual((w["start"], w["end"]), (r["start"], r["end"]))
                self.assertEqual(w["target_body_sha256"], r["target_body_sha256"])
                self.assertEqual(w["source"]["body_sha256"], r["source_body_sha256"])


if __name__ == "__main__":
    unittest.main()
