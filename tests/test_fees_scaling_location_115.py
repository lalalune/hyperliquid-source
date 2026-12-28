"""RE-004 #3913: the panic Location 0x6493610 of node #115 comes from the compiled fee scaling function."""
import hashlib
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-004-i3913-fees-scaling-location"
BINARY = ROOT / "artifacts/node/115/hl-node"


class ScalingLocation(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-004-i3913-fees-scaling-location/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/l1/Cargo.toml', 'harness/l1/src/fees/compute.rs', 'harness/l1/src/fees/mod.rs', 'harness/l1/src/lib.rs', 'harness/src/main.rs', 'offline.log', 'scaled.o', 'site.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_source_has_the_unwrap_at_the_named_place(self):
        line = (PACKET / "harness/l1/src/fees/compute.rs").read_text().splitlines()[44]
        self.assertEqual(line[41:49], "unwrap()")

    @unittest.skipUnless(BINARY.is_file() and BINARY.stat().st_size > 1 << 20, "node 115 binary absent")
    def test_function_location_and_controls(self):
        p = subprocess.run([sys.executable, "-B", str(PACKET / "site.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stdout + p.stderr)
        self.assertIn("0x6493610: 24 bytes equal, l1/src/fees/compute.rs:45:42, named by 3 fields", p.stdout)
        self.assertIn("381 changed objects rejected", p.stdout)
        self.assertIn(p.stdout.strip(), (PACKET / "offline.log").read_text())


if __name__ == "__main__":
    unittest.main()
