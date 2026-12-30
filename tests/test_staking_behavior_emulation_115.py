import hashlib
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-008-node115-staking-behavior-emulation"

STAKING_CRATES = [
    "src/node115-staking-error-text",
    "src/node115-validator-epoch-ring",
    "src/node115-link-staking-state",
    "src/node115-staking-projection",
    "src/node115-staking-weight-comparison",
    "src/node115-validator-unregister",
    "src/node115-staking",
    "src/node115-alt-chain-fields",
    "src/node115-alt-chain-visitors",
    "src/node115-link-staking-logical-state",
    "src/node115-staking-field-visitors",
]


class StakingBehaviorEmulation115Test(unittest.TestCase):
    def test_manifest_sha256(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-008-node115-staking-behavior-emulation/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'emulate.py', 'offline.log', 'vectors.tsv'])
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
        self.assertGreaterEqual(checked, 4)

    def test_live_emulation_and_corruption_controls(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(PKT / "emulate.py"), "--self-test"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn("OK: 269 emulated #115 staking vectors match (8/8 corruption controls rejected)", proc.stdout)

    def test_offline_rust_differential_suite_and_zero_registry(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_home:
            env = dict(os.environ)
            env["CARGO_HOME"] = tmp_home
            env["CARGO_BUILD_JOBS"] = "8"
            for crate in STAKING_CRATES:
                lock = (ROOT / crate / "Cargo.lock").read_text()
                self.assertNotIn("registry+", lock, f"registry dep in {crate}/Cargo.lock")
            subprocess.run(
                [
                    "cargo",
                    "+1.95.0",
                    "test",
                    "--offline",
                    "--locked",
                    "--manifest-path",
                    str(ROOT / "src/node115-staking/Cargo.toml"),
                    "--test",
                    "behavior_emulation_115",
                ],
                cwd=ROOT,
                env=env,
                check=True,
                capture_output=True,
                text=True,
            )


if __name__ == "__main__":
    unittest.main()
