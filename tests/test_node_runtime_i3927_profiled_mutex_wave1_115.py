#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Offline #115 verification for RE-012-i3927-node-runtime-profiled-mutex-wave1."""
from __future__ import annotations

import hashlib
import json
import os
import pathlib
import subprocess
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-012-i3927-node-runtime-profiled-mutex-wave1"
TARGET = ROOT / "artifacts/node/115/hl-node"


class TestNodeRuntimeProfiledMutexWave1115(unittest.TestCase):
    def test_manifest_hashes(self) -> None:
        manifest = PACKET / "MANIFEST.sha256"
        lines = [line.strip() for line in manifest.read_text(encoding="utf-8").splitlines() if line.strip()]
        self.assertEqual(len(lines), 10)
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in lines), ['README.md', 'bodies.bin', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/sampler/Cargo.toml', 'harness/sampler/src/lib.rs', 'harness/src/main.rs', 'offline.log', 'records.json', 'verify.py'])
        for line in lines:
            want, rel = line.split("  ", 1)
            got = hashlib.sha256((PACKET / rel).read_bytes()).hexdigest()
            self.assertEqual(got, want, f"MANIFEST mismatch for {rel}")

    def test_records_schema_and_relocs(self) -> None:
        doc = json.loads((PACKET / "records.json").read_text(encoding="utf-8"))
        self.assertEqual(doc["target_sha256"], "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
        self.assertEqual(doc["total_windows"], 3)
        self.assertEqual(doc["total_bytes"], 1589)
        self.assertEqual(doc["total_relocations"], 60)
        for rec in doc["records"]:
            self.assertIsInstance(rec["start"], int)
            self.assertIsInstance(rec["end"], int)
            self.assertEqual(rec["non_reloc_diff_bytes"], 0)
            self.assertTrue(rec["relocation_qualified"])
            for rel in rec["relocations"]:
                self.assertIsInstance(rel["kind"], int)
                self.assertEqual(rel["width"], 4)

    def test_verify_check_and_rebuild(self) -> None:
        if not TARGET.is_file():
            self.skipTest("pinned node #115 ELF absent in this checkout")
        env = dict(os.environ)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        has_rustc195 = (
            subprocess.run(["cargo", "+1.95.0", "--version"], capture_output=True, text=True, check=False).returncode == 0
            or "1.95.0"
            in subprocess.run(["cargo", "--version"], capture_output=True, text=True, check=False).stdout
        )
        flag = ["--rebuild", "--double-build"] if has_rustc195 else ["--check"]
        proc = subprocess.run(
            [sys.executable, "-O", "-B", str(PACKET / "verify.py"), *flag],
            cwd=ROOT,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("0 non-reloc diffs", proc.stdout)
        self.assertIn("binary_negative_controls: 6/6 rejected", proc.stdout)


if __name__ == "__main__":
    unittest.main()
