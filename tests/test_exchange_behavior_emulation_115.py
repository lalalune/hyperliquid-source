import hashlib
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-010-node115-exchange-behavior-emulation"
MIRROR = ROOT / "src/exchange/tests/data/behavior_emulation_115.tsv"


class ExchangeBehaviorEmulation115Test(unittest.TestCase):
    def test_manifest_sha256(self) -> None:
        mf = PKT / "MANIFEST.sha256"
        self.assertTrue(mf.is_file())
        checked = 0
        for line in mf.read_text().splitlines():
            if not line.strip():
                continue
            digest, rel = line.split(None, 1)
            path = PKT / rel
            self.assertTrue(path.is_file(), f"missing {rel}")
            self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), digest, rel)
            checked += 1
        self.assertEqual({line.split(None, 1)[1].strip().lstrip("*") for line in mf.read_text().splitlines() if line.strip()}, {'README.md', 'emulate.py', 'offline.log', 'vectors.tsv'})

    def test_live_emulation_and_negative_controls(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(PKT / "emulate.py"), "--self-test"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn("OK: 222 emulated #115 exchange vectors match across 13 FDEs", proc.stdout)
        self.assertIn("controls=5/5 rejected", proc.stdout)
        self.assertEqual((PKT / "vectors.tsv").read_bytes(), MIRROR.read_bytes())

    def test_offline_rust_differential_and_outcome_deployer(self) -> None:
        env = dict(os.environ, CARGO_HOME=tempfile.mkdtemp(prefix="ex_beh_"), CARGO_BUILD_JOBS="8")
        proc = subprocess.run(
            [
                "cargo", "+1.95.0", "test", "--offline", "--locked",
                "--manifest-path", "src/exchange/Cargo.toml",
                "--test", "behavior_emulation_115",
                "--test", "integration",
                "--test", "outcome_deployer",
                "--test", "outcome",
            ],
            cwd=ROOT,
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, f"src/exchange failed:\n{proc.stdout}\n{proc.stderr}")
        self.assertIn("0 failed;", proc.stdout)
        self.assertNotIn("0 passed; 0 failed;", proc.stdout)


if __name__ == "__main__":
    unittest.main()
