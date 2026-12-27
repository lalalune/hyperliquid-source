"""Tests for RE-004 Stream E1 assets/orderbook Wave-3 pure business-logic compiled-byte matches."""

from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
PACKET_DIR = (
    REPO_ROOT
    / "research"
    / "work-items"
    / "RE-004-node115-stream-e1-fees-book-logic-wave3-byte-matches"
)
VERIFY_SCRIPT = PACKET_DIR / "verify.py"
RECORDS_PATH = PACKET_DIR / "records.json"
MANIFEST_PATH = PACKET_DIR / "MANIFEST.sha256"
HARNESS_MAIN = PACKET_DIR / "harness" / "src" / "main.rs"


def setUpModule():
    # The FDE index is generated, untracked output; a fresh checkout has none.
    if not (REPO_ROOT / 'work/index/node-115-fde.tsv').is_file():
        subprocess.run([sys.executable, 'tools/fde_extents.py', '--release', '115'],
                       cwd=REPO_ROOT, check=True, capture_output=True)


class StreamE1FeesBookLogicWave3ByteMatches115Tests(unittest.TestCase):
    def test_verify_self_test_passes(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(VERIFY_SCRIPT), "--self-test"],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)
        self.assertIn("PASS: 9/9 relocation-qualified, 2064 B", proc.stdout)
        self.assertIn("4/4 negative controls rejected", proc.stdout)

    def test_records_schema_and_pure_logic_invariants(self) -> None:
        rec = json.loads(RECORDS_PATH.read_text(encoding="utf-8"))
        self.assertEqual(
            rec["target_binary"]["sha256"],
            "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301",
        )
        self.assertEqual(rec["summary"]["windows"], 9)
        self.assertEqual(rec["summary"]["total_bytes"], 2064)
        self.assertEqual(rec["summary"]["by_component"]["assets"]["windows"], 6)
        self.assertEqual(rec["summary"]["by_component"]["assets"]["bytes"], 1560)
        self.assertEqual(rec["summary"]["by_component"]["orderbook"]["windows"], 3)
        self.assertEqual(rec["summary"]["by_component"]["orderbook"]["bytes"], 504)
        for w in rec["windows"]:
            self.assertEqual(w["kind"], "logic")
            self.assertEqual(w["non_reloc_diffs"], 0)
            self.assertTrue(w["id"].startswith("node115-e1-w3-"))
            self.assertNotIn("core::", w["label"])
            self.assertNotIn("alloc::", w["label"])
            self.assertNotIn("std::", w["label"])

    def test_forbid_unsafe_code_on_harness(self) -> None:
        src = HARNESS_MAIN.read_text(encoding="utf-8")
        self.assertIn("#![forbid(unsafe_code)]", src)
        self.assertNotIn("unsafe {", src)

    def test_manifest_sha256_valid(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-004-node115-stream-e1-fees-book-logic-wave3-byte-matches/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/main.rs', 'licenses.json', 'records.json', 'verify.py'])
        proc = subprocess.run(
            ["sha256sum", "-c", str(MANIFEST_PATH)],
            cwd=PACKET_DIR,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)


if __name__ == "__main__":
    unittest.main()
