"""pdi gate handler 0x2c3c800 narrowing packet in node 115 (issue 3915; partial, no window)."""
import hashlib
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-006-node115-pdi-gate-handle-narrow"
BIN = ROOT / "artifacts/node/115/hl-node"


class PdiGateHandleNarrow(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-006-node115-pdi-gate-handle-narrow/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/base/Cargo.toml', 'harness/base/src/err.rs', 'harness/base/src/lib.rs', 'harness/l1/Cargo.toml', 'harness/l1/src/main.rs', 'harness/rust-toolchain.toml', 'narrow.py', 'offline.log'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            want, name = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), want, name)

    @unittest.skipUnless(BIN.exists(), "node 115 binary not present")
    def test_target_facts(self):
        run = subprocess.run([sys.executable, "-B", str(PACKET / "narrow.py")], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("target 0x2c3c800 0x2c3cb7b 891 bytes", run.stdout)
        self.assertIn("cmp byte ptr [r15+0x42af], 0x0", run.stdout)


if __name__ == "__main__":
    unittest.main()
