#!/usr/bin/env python3
"""Regression tests for RE-005-i3912-tagged-arm-newtype-fields (issue #3912, node #115)."""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-005-i3912-tagged-arm-newtype-fields"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


class TestActionWireI3912TaggedArmNewtypeFields115(unittest.TestCase):
    def test_manifest_and_clean_source(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-005-i3912-tagged-arm-newtype-fields/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'build.sh', 'driver.rs', 'offline.log', 'rebuilt.bin', 'records.json', 'verify.py'])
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
        self.assertIn("PASS: 3/3 FDEs relocation-qualified (1305 B total", proc.stdout)
        self.assertIn("39 +8B relocation shifts", proc.stdout)
        self.assertIn("3 extent truncations", proc.stdout)
        self.assertIn("10 rodata literal mutations", proc.stdout)

        doc = json.loads((PACKET / "records.json").read_bytes())
        self.assertEqual(doc["target_sha256"], TARGET_SHA256)
        self.assertEqual(doc["component"], "action-wire")
        sm = doc["summary"]
        self.assertEqual(sm["fdes"], 3)
        self.assertEqual(sm["total_bytes"], 1305)
        self.assertEqual(sm["relocation_qualified_fdes"], 3)
        self.assertEqual(sm["total_relocations"], 39)
        self.assertEqual(sm["non_relocation_bytes"], sm["equal_non_relocation_bytes"])
        outcome, role, trial = doc["records"]
        self.assertEqual([c["literal_ascii"] for c in outcome["caller_literals"]], ["Action", "OutcomeDeploy", "type", "outcomeDeploy"])
        self.assertEqual(outcome["caller_sites"], [{"site_va": "0x36b3efc", "target_va": "0x44b91b0"}])
        self.assertIn("0x44bd0a0", [r["target_va"] for r in outcome["resolved_relocations"]])
        self.assertEqual([c["literal_ascii"] for c in role["caller_literals"]], ["Action", "AuthorizeAqav2Role", "type", "authorizeAqav2Role"])
        self.assertEqual([c["literal_ascii"] for c in trial["caller_literals"]], ["Action", "StartFeeTrial", "type", "startFeeTrial"])
        self.assertEqual(trial["caller_sites"], [{"site_va": "0x36b3af1", "target_va": "0x36ab460"}])

        # Cross-check against research/byte-windows.json once synced on main
        sys.path.insert(0, str(ROOT / "tools"))
        import byte_progress

        bw = byte_progress.load_registry(ROOT, ROOT / "research/byte-windows.json")
        by_id = {w["id"]: w for w in bw["windows"]}
        by_start = {w["start"]: w for w in bw["windows"] if w.get("target") == "node115"}
        present = [r for r in doc["records"] if r["id"] in by_id]
        if present:
            for r in doc["records"]:
                w = by_start[r["start"]]
                self.assertEqual((w["start"], w["end"]), (r["start"], r["end"]))
                self.assertEqual(w["target_body_sha256"], r["target_body_sha256"])
            self.assertEqual(len(present), 3)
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
            for r in present:
                w = by_id[r["id"]]
                self.assertEqual(w["component"], "action-wire")
                self.assertNotIn("dependency", w)
                self.assertEqual((w["start"], w["end"]), (r["start"], r["end"]))
                self.assertEqual(w["target_body_sha256"], r["target_body_sha256"])
                # Wave 1 retains the unplaced build under the same node #115 window.
                while w["evidence"] != rec_rel:
                    prior = w["prior_candidate"]
                    for key in ("id", "component", "target", "start", "end", "target_body_sha256"):
                        self.assertEqual(prior[key], w[key])
                    w = prior
                self.assertEqual(w["source"]["body_sha256"], r["source_body_sha256"])


if __name__ == "__main__":
    unittest.main()
