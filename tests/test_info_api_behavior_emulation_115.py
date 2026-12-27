import hashlib
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-015-node115-info-api-behavior-emulation"


class InfoApiBehaviorEmulation115Test(unittest.TestCase):
    def test_manifest_sha256(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-015-node115-info-api-behavior-emulation/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'emulate.py', 'offline.log', 'vectors.tsv'])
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

    def test_emulate_self_test_130_vectors_and_8_controls(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-B", str(PKT / "emulate.py"), "--self-test"],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn("OK: 130 emulated #115 info-api vectors match across 13 FDEs", proc.stdout)
        self.assertIn("controls=8/8 rejected", proc.stdout)

    def test_offline_rust_differential_replay(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_home:
            env = dict(os.environ, CARGO_HOME=tmp_home, CARGO_BUILD_JOBS="4")
            proc = subprocess.run(
                [
                    "cargo",
                    "+1.95.0",
                    "test",
                    "--offline",
                    "--locked",
                    "--manifest-path",
                    str(ROOT / "src/info-api/Cargo.toml"),
                    "--test",
                    "behavior_emulation_115",
                ],
                cwd=ROOT,
                env=env,
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertIn("replay_all_130_emulated_node115_info_api_vectors ... ok", proc.stdout)


if __name__ == "__main__":
    unittest.main()
