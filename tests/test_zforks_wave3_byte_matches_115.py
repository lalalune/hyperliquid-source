"""Verification tests for RE-002-node115-zforks-wave3-byte-matches."""

import json
import runpy
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-node115-zforks-wave3-byte-matches"
VERIFY = PACKET / "verify.py"


class TestZforksWave3ByteMatches115(unittest.TestCase):
    def test_verify_script_and_negative_controls(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(VERIFY), "--self-test"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("PASS: RE-002-node115-zforks-wave3-byte-matches:", proc.stdout)
        self.assertIn("negative_controls=4/4", proc.stdout)

    def test_shard_owner_and_failed_rate_config_probe(self):
        start, end = 0x4efc300, 0x4efc810
        doc = json.loads((PACKET / "records.json").read_text())
        row, = [r for r in doc["records"] if r["start"] == start]
        failed = ROOT / "research/work-items/RE-012-node115-rate-config/records.json"
        peer = json.loads(failed.read_text())
        attempt, = [r for r in peer["records"] if r["start"] == start]
        self.assertEqual((row["end"], attempt["end"], attempt["source_size"]), (end, end, 1666))
        self.assertIsNone(attempt["comparison"])
        self.assertEqual(attempt["target_body_sha256"], row["target_body_sha256"])
        owner = dict(id=doc["window_prefix"] + "vendored-crates-4efc300", target="node115",
                     start=start, end=end, target_body_sha256=row["target_body_sha256"])
        with tempfile.TemporaryDirectory() as tmp, patch.object(sys, "path", sys.path.copy()):
            root = Path(tmp)
            collect = runpy.run_path(str(VERIFY))["collect_existing_intervals"]
            records = root / failed.relative_to(ROOT)
            records.parent.mkdir(parents=True)
            registry = root / "research/byte-windows.json"
            registry.write_text(json.dumps(dict(schema_version=1, shards=["shard.json"], windows=[])))
            other = dict(owner, id="other", start=end-1, end=end+1)
            (root / "shard.json").write_text(json.dumps(dict(schema_version=1, windows=[owner, other])))
            with patch.dict(collect.__globals__, ROOT=root):
                records.write_text(json.dumps(dict(peer, records=[attempt])))
                foreign = (end-1, end+1, "byte-windows.json:other")
                self.assertEqual(collect(), [foreign])
                records.write_text(json.dumps(dict(peer, records=[dict(attempt, target_body_sha256="0"*64)])))
                self.assertEqual(collect(), [foreign, (start, end, str(failed.relative_to(ROOT)))])

    def test_records_summary_and_strict_attribution(self) -> None:
        data = json.loads((PACKET / "records.json").read_text())
        self.assertEqual(
            data["target"]["sha256"],
            "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301",
        )
        summary = data["summary"]
        self.assertEqual(summary["total_windows"], 204)
        self.assertEqual(summary["total_bytes"], 91569)
        self.assertEqual(summary["crates_matched"], 28)
        self.assertEqual(len(data["records"]), 204)

        allowed_deps = {"vendored-crates", "rust-core", "rust-alloc", "rust-std"}
        crates = set()
        for rec in data["records"]:
            self.assertIn(rec["dependency"], allowed_deps)
            self.assertNotIn("zforks_w3_", rec["symbol"])
            self.assertIn(rec["match_tier"], {"unique_fde", "high_entropy_multi_copy"})
            crates.add(rec["crate"])

        for expected in ("hashbrown", "tokio", "futures-channel", "bytes", "hyper", "crossbeam-deque"):
            self.assertIn(expected, crates)


if __name__ == "__main__":
    unittest.main()
