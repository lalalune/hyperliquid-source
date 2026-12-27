"""RE-004 #3913: four open bodies near the fees of node #115 keep their true distance and claim no match."""
import hashlib
import importlib.util
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-004-i3913-fees-open-bodies"
BINARY = ROOT / "artifacts/node/115/hl-node"


class OpenBodies(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-004-i3913-fees-open-bodies/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'cases.json', 'compare.py', 'objects/237c590.o', 'objects/297b000.o', 'objects/2bed270.o', 'objects/4e386d0.o', 'offline.log', 'reader/Cargo.lock', 'reader/Cargo.toml', 'reader/l1/Cargo.toml', 'reader/l1/src/lib.rs', 'reader/l1/src/schedule.rs', 'reader/src/main.rs', 'reader/src/reader.rs', 'reassess/Cargo.lock', 'reassess/Cargo.toml', 'reassess/outside/Cargo.toml', 'reassess/outside/src/lib.rs', 'reassess/src/main.rs', 'reassess/src/reassess.rs', 'reassess/src/users.rs', 'reassess/src/wei.rs', 'results.json', 'sint/Cargo.lock', 'sint/Cargo.toml', 'sint/src/main.rs'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_nothing_is_called_a_match(self):
        rows = json.loads((PACKET / "results.json").read_text())
        self.assertEqual([r["node"] for r in rows], ["0x297b000", "0x237c590", "0x2bed270", "0x4e386d0"])
        for row in rows:
            self.assertFalse(row["equal"], row["node"])
            self.assertGreater(min(row["different"]), 0, row["node"])

    @unittest.skipUnless(BINARY.is_file() and BINARY.stat().st_size > 1 << 20, "node 115 binary absent")
    @unittest.skipUnless(importlib.util.find_spec("capstone"), "capstone absent")
    def test_distances_and_controls(self):
        p = subprocess.run([sys.executable, "-B", str(PACKET / "compare.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertEqual(p.stdout, (PACKET / "offline.log").read_text())


if __name__ == "__main__":
    unittest.main()
