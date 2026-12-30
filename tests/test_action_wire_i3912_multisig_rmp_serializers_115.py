#!/usr/bin/env python3
"""Regression tests for RE-005-i3912-multisig-rmp-serializers (issue #3912, node #115)."""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tests"), str(ROOT / "tools")]
from replaced_rows import unfilled  # noqa: E402
from byte_progress import load_registry

PACKET = ROOT / "research/work-items/RE-005-i3912-multisig-rmp-serializers"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


class TestActionWireI3912MultisigRmpSerializers115(unittest.TestCase):
    def test_manifest_and_clean_source(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-005-i3912-multisig-rmp-serializers/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'build.sh', 'driver.rs', 'offline.log', 'rebuilt.bin', 'records.json', 'verify.py'])
        self.assertFalse((PACKET / "__pycache__").exists())
        driver = (PACKET / "driver.rs").read_text(encoding="utf-8")
        self.assertIn("#![forbid(unsafe_code)]", driver)
        self.assertNotIn("unsafe {", driver)

        manifest_lines = [
            line.strip()
            for line in (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        self.assertGreaterEqual(len(manifest_lines), 6)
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
        self.assertIn("PASS: 5/5 FDEs relocation-qualified (1973 B total", proc.stdout)
        self.assertIn("58 +8B relocation shifts", proc.stdout)
        self.assertIn("5 extent truncations", proc.stdout)
        self.assertIn("16 rodata literal mutations", proc.stdout)

        doc = json.loads((PACKET / "records.json").read_bytes())
        self.assertEqual(doc["target_sha256"], TARGET_SHA256)
        self.assertEqual(doc["component"], "action-wire")
        sm = doc["summary"]
        self.assertEqual(sm["fdes"], 5)
        self.assertEqual(sm["total_bytes"], 1973)
        self.assertEqual(sm["relocation_qualified_fdes"], 5)
        self.assertEqual(sm["total_relocations"], 58)
        self.assertEqual(sm["non_relocation_bytes"], sm["equal_non_relocation_bytes"])

        bw = load_registry(ROOT)
        by_id = {w["id"]: w for w in bw["windows"]}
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
        withdrawn = (0x46E1500, 0x53D7120)
        for r in doc["records"]:
            if r["start"] in withdrawn:
                self.assertNotIn(r["id"], by_id)
                continue
            w = unfilled(by_id[r["id"]])
            self.assertEqual(w["component"], "action-wire")
            self.assertNotIn("dependency", w)
            self.assertEqual((w["start"], w["end"]), (r["start"], r["end"]))
            self.assertEqual(w["target_body_sha256"], r["target_body_sha256"])
            while "relocations-wave" in w.get("evidence", "") and "prior_candidate" in w:
                nxt = w["prior_candidate"]
                self.assertEqual((w["id"], w["start"], w["end"], w["target_body_sha256"]),
                                 (nxt["id"], nxt["start"], nxt["end"], nxt["target_body_sha256"]))
                w = nxt
            if w["evidence"].endswith("/RE-005-i3912-multisig-rmp-link/comparison.json"):
                self.assertEqual(w["source"]["body_sha256"], r["target_body_sha256"])
                self.assertNotIn("relocations", w)
                w = w["prior_candidate"]
                self.assertEqual(w["id"], r["id"])
                self.assertEqual(w["source"]["path"], bin_rel)
            self.assertEqual(w["source"]["body_sha256"], r["source_body_sha256"])


if __name__ == "__main__":
    unittest.main()
