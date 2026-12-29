#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
"""Offline #115 verification for RE-012-i11361-votes-auctions-and-outcome-meta."""
from __future__ import annotations

import hashlib
import os
import pathlib
import subprocess
import sys
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-012-i11361-votes-auctions-and-outcome-meta"
TARGET = ROOT / "artifacts/node/115/hl-node"


class TestVotesAuctionsAndOutcomeMeta115(unittest.TestCase):
    def test_manifest_hashes(self) -> None:
        manifest = PACKET / "MANIFEST.sha256"
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-i11361-votes-auctions-and-outcome-meta/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'observations.txt', 'vectors.tsv', 'verify.py'])
        lines = [line.strip() for line in manifest.read_text(encoding="utf-8").splitlines() if line.strip()]
        self.assertEqual(len(lines), 4)
        for line in lines:
            want, rel = line.split("  ", 1)
            got = hashlib.sha256((PACKET / rel).read_bytes()).hexdigest()
            self.assertEqual(got, want, f"MANIFEST mismatch for {rel}")

    def test_vectors_and_observations_shape(self) -> None:
        rows = (PACKET / "vectors.tsv").read_text(encoding="utf-8").splitlines()
        self.assertEqual(rows[0], "request\tcase\tstatus\tbody")
        self.assertEqual(len(rows), 10)
        obs = (PACKET / "observations.txt").read_text(encoding="utf-8")
        self.assertIn("a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301", obs)
        self.assertIn("negative controls: 5/5 single-byte #115 instruction mutations rejected", obs)
        self.assertIn("gas auction constructor rel[0x64e6b68]=0x3be5a00: 3 indirect callers", obs)

    def test_verify_self_test(self) -> None:
        if not TARGET.is_file():
            self.skipTest("pinned node #115 ELF absent in this checkout")
        env = dict(os.environ)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        proc = subprocess.run(
            [sys.executable, "-O", "-B", str(PACKET / "verify.py"), "--self-test"],
            cwd=ROOT,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("negative controls: 5/5", proc.stdout)


if __name__ == "__main__":
    unittest.main()
