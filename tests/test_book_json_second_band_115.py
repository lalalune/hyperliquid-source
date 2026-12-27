"""Recheck the RE-006-i3915-book-json-second-band packet against node #115 and its registry shard."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-006-i3915-book-json-second-band"


class TestBookJsonSecondBand(unittest.TestCase):
    def test_manifest_and_vendored_crates(self):
        self.assertEqual({line.split(None, 1)[1].strip().lstrip("*") for line in (PKT / "MANIFEST.sha256").read_text().splitlines() if line.strip()}, {'README.md', 'bodies.bin', 'cases.json', 'offline.log', 'records.json', 'state/Cargo.lock', 'state/Cargo.toml', 'state/b/Cargo.toml', 'state/b/src/main.rs', 'state/l/Cargo.toml', 'state/l/build.rs', 'state/l/src/action_variants.rs', 'state/l/src/agents.rs', 'state/l/src/book.rs', 'state/l/src/bridge.rs', 'state/l/src/exch.rs', 'state/l/src/family.rs', 'state/l/src/lib.rs', 'state/l/src/locus.rs', 'state/l/src/oracle_hip3.rs', 'state/l/src/records.rs', 'state/l/src/small.rs', 'state/l/src/spot_evm.rs', 'state/l/src/trackers.rs', 'state/l/src/votes.rs', 'state/u/Cargo.toml', 'state/u/src/lib.rs', 'verify.py'})
        for line in (PKT / "MANIFEST.sha256").read_text().splitlines():
            want, rel = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PKT / rel).read_bytes()).hexdigest(), want, rel)
        self.assertNotIn("registry+", (PKT / "state/Cargo.lock").read_text())

    def test_replay_and_controls(self):
        if not (ROOT / "artifacts/node/115/hl-node").exists():
            self.skipTest("target binary not present")
        out = subprocess.run([sys.executable, "-B", str(PKT / "verify.py"), "--controls"], capture_output=True, text=True, check=True).stdout
        self.assertEqual(out, (PKT / "offline.log").read_text())

    def test_shard_holds_the_records(self):
        models = json.loads((PKT / "records.json").read_text())["models"]
        rows = json.loads((ROOT / "research/byte-windows/re006-i3915-book-json-second-band.json").read_text())["windows"]
        def orig_sha(w, want):
            cur = w
            while isinstance(cur, dict) and cur["source"]["body_sha256"] != want and "prior_candidate" in cur:
                cur = cur["prior_candidate"]
            return cur["source"]["body_sha256"]
        self.assertEqual([(w["start"], w["end"], w["target_body_sha256"], orig_sha(w, m["body_sha256"])) for w, m in zip(rows, models)],
                         [(int(m["address"], 16), int(m["end"], 16), m["target_body_sha256"], m["body_sha256"]) for m in models])
        self.assertEqual(len(rows), len(models))


if __name__ == "__main__":
    unittest.main()
