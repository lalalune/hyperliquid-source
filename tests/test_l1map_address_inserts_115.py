"""Three #115 L1Map inserts with 20-byte keys (0x4dd4f80, 0x4dda030, 0x4ddab60), issue 3906."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-foundation-l1map-address-inserts"
CENSUS = ROOT / "research/work-items/RE-008-alt-state-decoders/census.py"


class L1MapAddressInserts(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-node115-foundation-l1map-address-inserts/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'census.json', 'offline.log', 'plan.json', 'rows.rs', 'select.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            want, name = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), want, name)

    def test_stored_windows(self):
        run = subprocess.run([sys.executable, "-B", str(CENSUS), "--packet", str(PACKET), "--verify"],
                             cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("verified 3 windows 4251 bytes 4104 raw-equal", run.stdout)

    def test_registered_once(self):
        prefix = json.loads((PACKET / "plan.json").read_text())["prefix"]
        rows = json.loads((ROOT / "research/byte-windows/fp-foundation.json").read_text())["windows"]
        mine = sorted((w["start"], w["end"]) for w in rows if w["id"].startswith(prefix))
        self.assertEqual(mine, [(0x4dd4f80, 0x4dd5557), (0x4dda030, 0x4dda626), (0x4ddab60, 0x4ddb02e)])


if __name__ == "__main__":
    unittest.main()
