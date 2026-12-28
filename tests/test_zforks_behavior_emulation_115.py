"""RE-002 #3929: verify live #115 emulation of open z_forks (reth-rpc-server-types, reth-ethereum-forks, reth-rpc-eth-types)."""
import hashlib
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-i3929-zforks-behavior-emulation"


class TestZforksBehaviorEmulation115(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-i3929-zforks-behavior-emulation/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'emulate.py', 'offline.log', 'vectors.tsv'])
        rows = [
            line.strip().split("  ", 1)
            for line in (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        self.assertGreaterEqual(len(rows), 4)
        for want, name in rows:
            target = PACKET / name
            self.assertTrue(target.is_file(), f"missing {name}")
            got = hashlib.sha256(target.read_bytes()).hexdigest()
            self.assertEqual(got, want, f"digest mismatch for {name}")

    @unittest.skipUnless((ROOT / "artifacts/node/115/hl-node").exists(), "needs #115 binary")
    def test_live_emulation_and_binary_mutation_controls(self):
        run = subprocess.run(
            [sys.executable, "-B", str(PACKET / "emulate.py"), "--self-test"],
            capture_output=True,
            text=True,
        )
        self.assertEqual(run.returncode, 0, run.stderr + run.stdout)
        self.assertIn("58 emulated #115 z_forks vectors match across 3 forks", run.stdout)
        self.assertIn("25/25 EthereumHardfork names verified", run.stdout)
        self.assertIn("8/8 binary-mutation controls changed output", run.stdout)


if __name__ == "__main__":
    unittest.main()
