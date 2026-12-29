"""Tests for RE-002-i11389-sendraw-stream-p09 (node #115, issue #11389)."""
from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
PACKET = REPO_ROOT / "research/work-items/RE-002-i11389-sendraw-stream-p09"
TARGET_ELF = REPO_ROOT / "artifacts/node/115/hl-node"
FDE_INDEX = REPO_ROOT / "work/index/node-115-fde.tsv"
SHARD = REPO_ROOT / "research/byte-windows/vendored-crates-i11389-sendraw-stream-p09.json"


class TestI11389SendrawStream115(unittest.TestCase):
    def test_manifest_digests(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-i11389-sendraw-stream-p09/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'bodies.json', 'build.py', 'census.json', 'config.json', 'harness/Cargo.lock', 'harness/Cargo.toml.in', 'harness/src/main.rs', 'offline.log', 'verify.py'])
        lines = [l for l in (PACKET / "MANIFEST.sha256").read_text().splitlines() if l.strip()]
        self.assertGreaterEqual(len(lines), 10)
        for line in lines:
            expected, rel = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), expected, rel)

    def test_census_and_registry_row(self) -> None:
        doc = json.loads((PACKET / "census.json").read_text())
        self.assertFalse(doc["captured_binary_executed"])
        self.assertEqual([(r["start"], r["end"]) for r in doc["records"]], [(0x16FD060, 0x16FD254)])
        self.assertEqual(doc["summary"]["raw_equal_bytes"], 468)
        self.assertEqual(doc["summary"]["callee_conflicts"], 0)
        rows = json.loads(SHARD.read_text())["windows"]
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual((row["start"], row["end"]), (0x16FD060, 0x16FD254))
        self.assertEqual(row["component"], "foundation")
        self.assertEqual(row["dependency"], "vendored-crates")
        self.assertIn("StreamDeserializer<StrRead, alloy_primitives::Bytes>", row["label"])
        self.assertEqual(row["evidence"], "research/work-items/RE-002-i11389-sendraw-stream-p09/census.json")
        index = json.loads((REPO_ROOT / "research/byte-windows.json").read_text())
        self.assertIn(str(SHARD.relative_to(REPO_ROOT)), index["shards"])

    def test_verifier(self) -> None:
        if not TARGET_ELF.exists() or not FDE_INDEX.exists():
            self.skipTest("needs artifacts/node/115/hl-node and make fde-index")
        out = subprocess.run([sys.executable, str(PACKET.relative_to(REPO_ROOT) / "verify.py")], cwd=REPO_ROOT,
                             capture_output=True, text=True, check=True).stdout
        stats = json.loads(out.strip().splitlines()[-1])
        self.assertEqual(stats["records_verified"], 1)
        self.assertEqual(stats["bytes"], 500)
        self.assertEqual(stats["raw_equal_bytes"], 468)
        self.assertEqual(stats["relocation_fields"], 9)
        self.assertEqual(stats["mutation_rejections"], 3)
        self.assertEqual(stats["caller_checks"], 1)


if __name__ == "__main__":
    unittest.main()
