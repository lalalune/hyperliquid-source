"""Regression test for RE-011-i3917-freeze-height-10e8."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-011-i3917-freeze-height-10e8"
SHARD = ROOT / "research/byte-windows/bridge-p01.json"
sys.path.insert(0, str(ROOT / "tests"))
from replaced_rows import ReplacedRows  # noqa: E402


class FreezeHeight10e8Tests(unittest.TestCase):
    def test_manifest(self) -> None:
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()), ['Cargo.lock', 'Cargo.toml', 'README.md', 'bodies.bin', 'offline.log', 'probe.rs', 'records.json', 'verify.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, path = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / path).read_bytes()).hexdigest(), digest, path)

    def test_verify_rebuilds_and_checks_both_copies(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(PACKET / "verify.py")],
            cwd=ROOT,
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("total 2 FDEs, 12 relocations, 58 flips, 470 bytes", proc.stdout)
        self.assertEqual(proc.stdout.count("211/211 outside RELA"), 2)

    def test_windows_registered(self) -> None:
        records = json.loads((PACKET / "records.json").read_text())["records"]
        self.assertEqual([r["start"] for r in records], [0x2BEE670, 0x54C9A90])
        by_start = dict((w["start"], w) for w in json.loads(SHARD.read_text())["windows"])
        chain = ReplacedRows(ROOT, json.loads((ROOT / "research/byte-windows.json").read_text()))
        for rec in records:
            # A later packet may have filled the fields; the row it replaced must have this compiled body.
            win = chain.pinned(by_start[rec["start"]], lambda w: w["source"]["body_sha256"] == rec["source_body_sha256"])
            self.assertEqual(win["end"], rec["end"])
            self.assertEqual(win["component"], "bridge")
            self.assertEqual(win["source"]["body_sha256"], rec["source_body_sha256"])
            self.assertEqual(win["target_body_sha256"], rec["target_sha256"])


if __name__ == "__main__":
    unittest.main()
