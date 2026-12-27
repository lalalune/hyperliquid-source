import hashlib
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-010-node115-holding-collect"


class HoldingCollect(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-010-node115-holding-collect/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/bin/Cargo.toml', 'harness/bin/src/main.rs', 'harness/l1/Cargo.toml', 'harness/l1/src/asset/mod.rs', 'harness/l1/src/asset/pdi.rs', 'harness/l1/src/cap.rs', 'harness/l1/src/count.rs', 'harness/l1/src/lib.rs', 'harness/l1/src/perp_meta.rs', 'harness/l1/src/qtys/impl_sz.rs', 'harness/l1/src/qtys/mod.rs', 'harness/l1/src/scan.rs', 'harness/l1/src/smallmap.rs', 'harness/l1/src/spot_value.rs', 'offline.log', 'records.json', 'specs.json', 'verify.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_records_and_controls(self):
        run = subprocess.run(
            [sys.executable, "-B", str(PACKET / "verify.py"), "--self-test"], capture_output=True, text=True
        )
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertEqual(run.stdout.count("control rejected"), 7)
        self.assertIn("1 windows, 496 bytes, 470 raw-equal", run.stdout)
        self.assertIn("0 differences outside relocation fields", run.stdout)


if __name__ == "__main__":
    unittest.main()
