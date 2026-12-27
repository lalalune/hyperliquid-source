import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-007-node115-dex-registry-deployer-label-st1"


class DexRegistryDeployerLabelSt1(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-007-node115-dex-registry-deployer-label-st1/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/main.rs', 'harness/support/Cargo.toml', 'harness/support/src/lib.rs', 'negatives.py', 'objects.py', 'offline.log', 'records.json', 'register.py', 'targets.json', 'verify.py', 'windows.json'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_records_and_controls(self):
        run = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py"), "--self-test"], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertIn("differences_outside_relocations=0", run.stdout)
        self.assertIn("controls rejected=6/6", run.stdout)

    def test_windows_match_records(self):
        windows = json.loads((PACKET / "windows.json").read_text())["windows"]
        records = json.loads((PACKET / "records.json").read_text())["records"]
        self.assertEqual([(w["id"], w["start"], w["end"]) for w in windows], [(r["id"], r["start"], r["end"]) for r in records])
        self.assertTrue(all(w["component"] == "dex-registry" for w in windows))


if __name__ == "__main__":
    unittest.main()
