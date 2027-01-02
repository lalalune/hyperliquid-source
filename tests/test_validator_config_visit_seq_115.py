import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-008-node115-validator-config-visit-seq"


class ValidatorConfigVisitSeqTests(unittest.TestCase):
    def test_replay_and_corruption_controls(self):
        run = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py"), "--controls"], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("verified 1 functions 686 bytes", run.stdout)

    def test_manifest(self):
        for line in (PACKET / "MANIFEST.sha256").read_text(encoding='utf-8').splitlines():
            digest, name = line.split(maxsplit=1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_registered_windows(self):
        shard = json.loads((ROOT / "research/byte-windows/seven-consensus-01-1226.json").read_text(encoding='utf-8'))
        rows = {w["id"]: (w["start"], w["end"], w["component"]) for w in shard["windows"]}
        for m in json.loads((PACKET / "records.json").read_text(encoding='utf-8'))["models"]:
            start = int(m["address"], 16)
            self.assertEqual(rows[f"s1226-consensus-01-{start:x}"], (start, int(m["end"], 16), m["component"]))


if __name__ == "__main__":
    unittest.main()
