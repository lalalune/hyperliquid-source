"""Check the seventeenth node #115 staking identity batch against the target."""

import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402

PACKET = "research/work-items/RE-008-node115-staking-identity-batch-17"
REGISTERED = {"category_count"}


def evidence(window):
    """The evidence of a window and of the candidates it replaced."""
    while window:
        yield window.get("evidence")
        window = window.get("prior_candidate")


class StakingIdentityBatch17Tests(unittest.TestCase):
    def test_saved_bodies_and_controls(self):
        result = subprocess.run(
            [sys.executable, "-B", str(ROOT / PACKET / "verify.py"), "--static"],
            capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("controls rejected: 1669 byte changes, 23 destinations", result.stdout)

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-008-node115-staking-identity-batch-17/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'probe.rs', 'records.json', 'verify.py'])
        for line in (ROOT / PACKET / "MANIFEST.sha256").read_text().splitlines():
            expected, name = line.split("  ")
            self.assertEqual(hashlib.sha256((ROOT / PACKET / name).read_bytes()).hexdigest(), expected, name)

    def test_registered_windows(self):
        records = json.loads((ROOT / PACKET / "records.json").read_text())["records"]
        windows = byte_progress.load_registry(ROOT)["windows"]
        ours = [w for w in windows if f"{PACKET}/records.json" in evidence(w)]
        self.assertEqual([(w["start"], w["end"]) for w in ours],
                         [(r["start"], r["end"]) for r in records if r["name"] in REGISTERED])
        # Moved from staking: the code cites l1/src/exchange/stake_requirement.rs (RE-001-node115-function-owners).
        self.assertEqual({w["component"] for w in ours}, {"exchange"})


if __name__ == "__main__":
    unittest.main()
