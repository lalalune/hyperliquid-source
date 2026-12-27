"""Recheck the node 115 L1Map struct drop glue windows against the captured bytes, with controls."""
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-node115-rust-core-l1map-struct-drops"


class L1MapStructDrops(unittest.TestCase):
    def test_check(self):
        r = subprocess.run([sys.executable, "-B", str(PACKET / "tools/packet.py"), str(PACKET), "--check"],
                           capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("check: 4 functions, 3412 bytes, 3200 raw-equal", r.stdout)
        self.assertIn(", 0 differences outside 55 relocation fields", r.stdout)

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-node115-rust-core-l1map-struct-drops/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['./README.md', './bodies.bin', './build.sh', './offline.log', './packet.json', './probe/main.rs', './records.json', './tools/packet.py', './tools/relmatch.py', './tools/relnode.py', './tools/relobj.py'])
        r = subprocess.run(["sha256sum", "-c", "--quiet", "MANIFEST.sha256"], cwd=PACKET, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)


if __name__ == "__main__":
    unittest.main()
