import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-008-node115-unjailed-stakes"


class UnjailedStakesTests(unittest.TestCase):
    def test_replay_and_corruption_controls(self):
        run = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py"), "--controls"], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("verified 1 functions 478 bytes", run.stdout)

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-008-node115-unjailed-stakes/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'cases.json', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/base/Cargo.toml', 'harness/base/src/l1_map.rs', 'harness/base/src/lib.rs', 'harness/jem/Cargo.toml', 'harness/jem/src/lib.rs', 'harness/src/main.rs', 'harness/src/stakes.rs', 'offline.log', 'records.json', 'verify.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(maxsplit=1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_registered_windows(self):
        # RE-008-i3926-unjailed-stake-vec-5b7fca0 rebuilt the same function in the same
        # days. The registry counts a window once, so its raw-equal row stands for both.
        rows = json.loads((ROOT / "research/byte-windows/unjailed-stake-vec-5b7fca0.json").read_text())["windows"]
        models = json.loads((PACKET / "records.json").read_text())["models"]
        self.assertEqual([(w["start"], w["end"], w["component"]) for w in rows],
                         [(int(m["address"], 16), int(m["end"], 16), m["component"]) for m in models])
        for row in rows:
            self.assertEqual(row["source"]["body_sha256"], row["target_body_sha256"])


if __name__ == "__main__":
    unittest.main()
