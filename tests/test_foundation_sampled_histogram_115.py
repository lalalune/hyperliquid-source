"""Replay RE-001-node115-foundation-sampled-histogram against node #115 (#3906): the sampled histogram wrapper 0x15494d0."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-foundation-sampled-histogram"


class SampledHistogram(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-node115-foundation-sampled-histogram/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['./README.md', './base/Cargo.toml', './base/src/histogram.rs', './base/src/lib.rs', './base/src/sampled.rs', './base/src/sampler.rs', './bodies.bin', './callers.py', './harness/Cargo.lock', './harness/Cargo.toml', './harness/src/main.rs', './offline.log', './packet.json', './rebuild.py', './records.json', './sweep.py', './variants/few-first-or.rs', './variants/if-else-stride.rs', './variants/max-stride.rs', './variants/negated-and.rs', './variants/short-circuit-or.rs', './variants/store-in-both-arms.rs'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            expected, name = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), expected, name)

    def test_replay_and_registry(self):
        run = subprocess.run([sys.executable, "-B", str(PACKET / "rebuild.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        totals = json.loads(run.stdout.splitlines()[0])
        self.assertEqual((totals["functions"], totals["bytes"], totals["raw_equal_bytes"]), (1, 306, 274))
        self.assertIn("negative controls rejected: 5", run.stdout)
        packet = json.loads((PACKET / "packet.json").read_text())
        records = json.loads((PACKET / "records.json").read_text())["records"]
        self.assertEqual([r["start"] for r in records], [0x15494d0])
        windows = json.loads((ROOT / packet["shard"]).read_text())["windows"]
        self.assertEqual([(w["start"], w["end"]) for w in windows], [(r["start"], r["end"]) for r in records])
        self.assertTrue(all(w["component"] == "foundation" and "dependency" not in w for w in windows))

    def test_callees(self):
        records = json.loads((PACKET / "records.json").read_text())["records"]
        callees = {c[0]: c[2] for c in records[0]["callees"]}
        self.assertEqual(callees["_ZN4base7sampler6one_in"], "0x1562120")
        self.assertEqual(callees["_ZN4base9histogram9Histogram7observe"], "0x1547530")
        self.assertEqual(callees["_ZN11parking_lot9raw_mutex8RawMutex11unlock_slow"], "0x5bb5650")


if __name__ == "__main__":
    unittest.main()
