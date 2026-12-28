import hashlib
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-007-node115-dex-registry-behavior-emulation"


class DexRegistryBehaviorEmulation115Test(unittest.TestCase):
    def test_manifest_sha256(self) -> None:
        checked = 0
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-007-node115-dex-registry-behavior-emulation/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'emulate.py', 'offline.log', 'vectors.tsv'])
        for line in (PKT / "MANIFEST.sha256").read_text().splitlines():
            if line.strip():
                digest, rel = line.split(None, 1)
                self.assertEqual(hashlib.sha256((PKT / rel).read_bytes()).hexdigest(), digest, rel)
                checked += 1
        self.assertGreaterEqual(checked, 4)

    def test_emulate_self_test_and_controls(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-B", str(PKT / "emulate.py"), "--self-test"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn("OK: 672 emulated #115 dex-registry vectors match", proc.stdout)
        self.assertIn("controls=12/12 rejected", proc.stdout)

    def test_deploy_and_sub_deployer_admission_emulators(self) -> None:
        for rel in (
            "research/work-items/RE-010-node115-set-sub-deployers-adapter/verify.py",
            "research/work-items/RE-010-node115-set-sub-deployers-action/verify.py",
            "research/work-items/RE-010-node115-dex-disable-precedence/authorization-emulation/verify.py",
        ):
            proc = subprocess.run(
                [sys.executable, "-B", str(ROOT / rel)],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertIn("OK:", proc.stdout, rel)

    def test_offline_rust_crates_empty_cargo_home_zero_registry(self) -> None:
        crates = (
            "src/dex-registry",
            "src/node115-hip3-disabled-record",
            "src/node115-hip3-disabled-state-codec",
        )
        for crate in crates:
            lock = (ROOT / crate / "Cargo.lock").read_text()
            self.assertNotIn("registry+", lock, f"registry dependency in {crate}/Cargo.lock")
        with tempfile.TemporaryDirectory() as tmp_home:
            env = dict(os.environ, CARGO_HOME=tmp_home)
            for crate in crates:
                proc = subprocess.run(
                    [
                        "cargo",
                        "+1.95.0",
                        "test",
                        "--offline",
                        "--locked",
                        "--manifest-path",
                        str(ROOT / crate / "Cargo.toml"),
                    ],
                    cwd=ROOT,
                    env=env,
                    capture_output=True,
                    text=True,
                    check=True,
                )
                self.assertIn("test result: ok.", proc.stdout, crate)


if __name__ == "__main__":
    unittest.main()
