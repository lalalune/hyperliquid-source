"""Second-copy User-to-set L1Map rows visitors of node #115, issue 3906."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-foundation-rows-hinted-second-copy"
CENSUS = ROOT / "research/work-items/RE-008-alt-state-decoders/census.py"


class RowsHintedSecondCopy(unittest.TestCase):
    def test_manifest(self):
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            want, name = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), want, name)

    def test_stored_windows(self):
        run = subprocess.run([sys.executable, "-B", str(CENSUS), "--packet", str(PACKET), "--verify"],
                             cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("verified 4 windows 4954 bytes 4696 raw-equal", run.stdout)

    def test_registered_once(self):
        prefix = json.loads((PACKET / "plan.json").read_text())["prefix"]
        rows = json.loads((ROOT / "research/byte-windows/fp-foundation.json").read_text())["windows"]
        mine = sorted((w["start"], w["end"]) for w in rows if w["id"].startswith(prefix))
        self.assertEqual(mine, [(0x5982040, 0x59825d3), (0x5984e20, 0x59853b3), (0x59a52e0, 0x59a56fa), (0x59bf8f0, 0x59bfd0a)])


if __name__ == "__main__":
    unittest.main()
