"""Recheck the p06 L1Map L1Map::insert family windows against the captured bytes, with controls."""
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-p06-l1map-insert-family"


class P06L1mapInsertFamily(unittest.TestCase):
    def test_check(self):
        r = subprocess.run([sys.executable, "-B", str(PACKET / "tools/packet.py"), str(PACKET), "--check"],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("check: 5 functions, 6906 bytes, 6477 raw-equal", r.stdout)
        self.assertIn(", 0 differences outside 115 relocation fields", r.stdout)

    def test_manifest(self):
        self.assertEqual({line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()}, {'bodies.bin', 'build.sh', 'Cargo.lock', 'Cargo.toml', 'offline.log', 'packet.json', 'README.md', 'records.json', 'src/l1_map/entry.rs', 'src/l1_map/mod.rs', 'src/lib.rs', 'tools/cmpsym.py', 'tools/packet.py', 'tools/relmatch.py', 'tools/relnode.py', 'tools/relobj.py', 'tools/xrefs.py'})
        r = subprocess.run(["sha256sum", "-c", "--quiet", "MANIFEST.sha256"], cwd=PACKET, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)


if __name__ == "__main__":
    unittest.main()
