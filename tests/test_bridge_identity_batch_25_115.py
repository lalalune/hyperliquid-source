"""Regression test for RE-011-node115-bridge-identity-batch-25."""
from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-011-node115-bridge-identity-batch-25"
sys.path.insert(0, str(ROOT / "tests"))
from replaced_rows import ReplacedRows  # noqa: E402


class BridgeIdentityBatch25Tests(unittest.TestCase):
    def test_verify_rebuilds_and_checks_all_11_fdes(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(PACKET / "verify.py")],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn("total 11 FDEs,", proc.stdout)
        self.assertIn("4859 bytes", proc.stdout)

    def test_all_11_windows_registered_in_fp_bridge(self) -> None:
        records = json.loads((PACKET / "records.json").read_text())["records"]
        self.assertEqual(len(records), 11)
        fp = json.loads((ROOT / "research/byte-windows/fp-bridge.json").read_text())
        by_start = {w["start"]: w for w in fp["windows"]}
        chain = ReplacedRows(ROOT, json.loads((ROOT / "research/byte-windows.json").read_text()))
        for rec in records:
            self.assertIn(rec["start"], by_start, f"missing {hex(rec['start'])}")
            # A later packet may have filled the fields; the row it replaced must have this compiled body.
            win = chain.pinned(by_start[rec["start"]], lambda w: w["source"]["body_sha256"] == rec["source_body_sha256"])
            self.assertEqual(win["end"], rec["end"])
            self.assertEqual(win["source"]["body_sha256"], rec["source_body_sha256"])
            self.assertEqual(win["target_body_sha256"], rec["target_sha256"])


if __name__ == "__main__":
    unittest.main()
