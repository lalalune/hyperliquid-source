"""Check the sixth node #115 staking identity batch against the target."""

import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402

PACKET = "research/work-items/RE-008-node115-staking-identity-batch-6"
REGISTERED = {"stake_rows"}


def evidence(window):
    """The evidence of a window and of the candidates it replaced."""
    while window:
        yield window.get("evidence")
        window = window.get("prior_candidate")


class StakingIdentityBatch6Tests(unittest.TestCase):
    def test_saved_bodies_and_controls(self):
        result = subprocess.run(
            [sys.executable, "-B", str(ROOT / PACKET / "verify.py"), "--static"],
            capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("controls rejected: 1315 byte changes, 12 destinations", result.stdout)

    def test_manifest(self):
        entries = []
        for line in (ROOT / PACKET / "MANIFEST.sha256").read_text().splitlines():
            if not line.strip():
                continue
            expected, name = line.split("  ")
            self.assertEqual(hashlib.sha256((ROOT / PACKET / name).read_bytes()).hexdigest(), expected, name)
            entries.append(name)
        # The exact entry list, so a dropped line replaced by a duplicate cannot pass.
        self.assertEqual(
            sorted(entries),
            ['README.md', 'bodies.bin', 'probe.rs', 'records.json', 'verify.py'],
        )
        self.assertEqual(len(entries), 5)

    def test_registered_windows(self):
        records = json.loads((ROOT / PACKET / "records.json").read_text())["records"]
        windows = byte_progress.load_registry(ROOT)["windows"]
        ours = [w for w in windows if f"{PACKET}/records.json" in evidence(w)]
        self.assertEqual([(w["start"], w["end"]) for w in ours],
                         [(r["start"], r["end"]) for r in records if r["name"] in REGISTERED])
        self.assertEqual({w["component"] for w in ours}, {"staking"})


if __name__ == "__main__":
    unittest.main()
