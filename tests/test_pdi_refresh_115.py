"""pdi user refresh 0x2a88380 in node 115 (issue 3920)."""
import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-007-i3920-pdi-refresh"


class PdiRefresh(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-007-i3920-pdi-refresh/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['research/work-items/RE-007-i3920-pdi-refresh/README.md', 'research/work-items/RE-007-i3920-pdi-refresh/bodies.bin', 'research/work-items/RE-007-i3920-pdi-refresh/build.py', 'research/work-items/RE-007-i3920-pdi-refresh/census.json', 'research/work-items/RE-007-i3920-pdi-refresh/harness/Cargo.lock', 'research/work-items/RE-007-i3920-pdi-refresh/harness/Cargo.toml', 'research/work-items/RE-007-i3920-pdi-refresh/harness/b/Cargo.toml', 'research/work-items/RE-007-i3920-pdi-refresh/harness/b/src/main.rs', 'research/work-items/RE-007-i3920-pdi-refresh/harness/base/Cargo.toml', 'research/work-items/RE-007-i3920-pdi-refresh/harness/base/src/err.rs', 'research/work-items/RE-007-i3920-pdi-refresh/harness/base/src/lib.rs', 'research/work-items/RE-007-i3920-pdi-refresh/harness/dex/Cargo.toml', 'research/work-items/RE-007-i3920-pdi-refresh/harness/dex/src/lib.rs', 'research/work-items/RE-007-i3920-pdi-refresh/harness/ex/Cargo.toml', 'research/work-items/RE-007-i3920-pdi-refresh/harness/ex/src/lib.rs', 'research/work-items/RE-007-i3920-pdi-refresh/harness/rust-toolchain.toml', 'research/work-items/RE-007-i3920-pdi-refresh/negative.sh', 'research/work-items/RE-007-i3920-pdi-refresh/offline.log', 'research/work-items/RE-007-i3920-pdi-refresh/plan.json', 'tests/test_pdi_refresh_115.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            want, name = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((ROOT / name).read_bytes()).hexdigest(), want, name)

    def test_stored_window(self):
        run = subprocess.run([sys.executable, "-B", str(PACKET / "build.py"), "--verify"], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("1 windows 705 bytes 677 raw-equal", run.stdout)
        self.assertIn("0x2a88380 705 dex-registry 677", run.stdout)

    def test_registered_once(self):
        plan = json.loads((PACKET / "plan.json").read_text())
        rows = json.loads((ROOT / "research/byte-windows" / plan["shard"]).read_text())["windows"]
        stored = json.loads((PACKET / "census.json").read_text())["windows"]
        self.assertEqual([(w["start"], w["end"]) for w in rows], [(w["start"], w["end"]) for w in stored])
        self.assertEqual({w["component"] for w in rows}, {"dex-registry"})


if __name__ == "__main__":
    unittest.main()
