#!/usr/bin/env python3
"""Regression tests for RE-005-i3912-tagged-arm-bridge-deposit (issue #3912, node #115)."""
from __future__ import annotations

import hashlib
import json
import os
import runpy
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
before = runpy.run_path(str(ROOT / "research/work-items/RE-001-node115-four-list-owner-moves/owner_moves.py"))["before"]  # owners of that packet"s rows before it moved them
sys.path.insert(0, str(ROOT / "tests"))
from replaced_rows import unfilled  # noqa: E402
PACKET = ROOT / "research/work-items/RE-005-i3912-tagged-arm-bridge-deposit"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


class TestActionWireI3912TaggedArmBridgeDeposit115(unittest.TestCase):
    def test_manifest_and_clean_source(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-005-i3912-tagged-arm-bridge-deposit/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'build.sh', 'driver.rs', 'offline.log', 'rebuilt.bin', 'records.json', 'verify.py'])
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
        self.assertIn("PASS: 2/2 FDEs relocation-qualified (953 B total", proc.stdout)
        self.assertIn("31 +8B relocation shifts", proc.stdout)
        self.assertIn("2 extent truncations", proc.stdout)
        self.assertIn("13 rodata literal mutations", proc.stdout)

        doc = json.loads((PACKET / "records.json").read_bytes())
        self.assertEqual(doc["target_sha256"], TARGET_SHA256)
        self.assertEqual(doc["component"], "action-wire")
        sm = doc["summary"]
        self.assertEqual(sm["fdes"], 2)
        self.assertEqual(sm["total_bytes"], 953)
        self.assertEqual(sm["relocation_qualified_fdes"], 2)
        self.assertEqual(sm["total_relocations"], 31)
        self.assertEqual(sm["non_relocation_bytes"], sm["equal_non_relocation_bytes"])
        enum_rec, arm_rec = doc["records"]
        jt = [r for r in enum_rec["resolved_relocations"] if r["binding_kind"] == "jump_table"]
        self.assertEqual(len(jt), 1)
        self.assertEqual([e["literal_ascii"] for e in jt[0]["entries"]], ["Deposit", "InvalidatedWithdrawal", "RequestedWithdrawal", "FinalizedWithdrawal", "FinalizedValidatorSetUpdate", "RequestedValidatorSetUpdateEvent"])
        self.assertEqual(len(enum_rec["caller_sites"]), 4)
        self.assertEqual([c["literal_ascii"] for c in arm_rec["caller_literals"]], ["Action", "L1ValidatorVoteBridgeDeposit", "type", "l1ValidatorVoteBridgeDeposit"])
        self.assertEqual(arm_rec["caller_sites"], [{"site_va": "0x36b1771", "target_va": "0x421cde0"}])
        self.assertIn("0x46ccda0", [r["target_va"] for r in arm_rec["resolved_relocations"]])

        # Cross-check against research/byte-windows.json once synced on main
        bw = json.loads((ROOT / "research/byte-windows.json").read_bytes())
        by_id = {w["id"]: w for w in bw["windows"]}
        present = [r for r in doc["records"] if r["id"] in by_id]
        if present:
            self.assertEqual(len(present), 2)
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
                w = unfilled(before([by_id[r["id"]]])[0])
                self.assertEqual(w["component"], "action-wire")
                self.assertNotIn("dependency", w)
                self.assertEqual((w["start"], w["end"]), (r["start"], r["end"]))
                self.assertEqual(w["target_body_sha256"], r["target_body_sha256"])
                self.assertEqual(w["source"]["body_sha256"], r["source_body_sha256"])


if __name__ == "__main__":
    unittest.main()
