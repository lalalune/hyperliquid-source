import hashlib
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET_DIR = ROOT / "research/work-items/RE-012-node115-transport-behavior-emulation"
EMULATE_PY = PACKET_DIR / "emulate.py"
MANIFEST = PACKET_DIR / "MANIFEST.sha256"

SIBLING_X86_VERIFIERS = [
    ROOT / "research/work-items/RE-012-node115-server-is-node-ip/verify.py",
    ROOT / "research/work-items/RE-012-node115-rejection-encode-validation/verify.py",
    ROOT / "research/work-items/RE-012-node115-peer-waiter-validation/verify.py",
]


class TransportBehaviorEmulation115Tests(unittest.TestCase):
    def test_emulate_self_test_and_controls(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(EMULATE_PY), "--self-test"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}")
        self.assertIn("PASS: 115 live #115 emulated transport vectors", proc.stdout)
        self.assertIn("10/10 byte-patch controls rejected", proc.stdout)

    def test_manifest_sha256(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-node115-transport-behavior-emulation/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'emulate.py', 'offline.log', 'records.json', 'vectors.tsv'])
        self.assertTrue(MANIFEST.is_file(), "Missing MANIFEST.sha256")
        entries = []
        for raw_line in MANIFEST.read_text(encoding="utf-8").splitlines():
            line = raw_line.strip()
            if not line:
                continue
            digest, rel = line.split("  ", 1)
            target = PACKET_DIR / rel
            self.assertTrue(target.is_file(), f"Missing manifest entry: {rel}")
            actual = hashlib.sha256(target.read_bytes()).hexdigest()
            self.assertEqual(actual, digest, f"SHA-256 mismatch for {rel}")
            entries.append(rel)
        self.assertGreaterEqual(len(entries), 5)

    def test_sibling_x86_115_transport_verifiers(self) -> None:
        for script in SIBLING_X86_VERIFIERS:
            proc = subprocess.run(
                [sys.executable, str(script)],
                cwd=str(ROOT),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                proc.returncode,
                0,
                msg=f"{script.relative_to(ROOT)} failed:\nstdout:\n{proc.stdout}\nstderr:\n{proc.stderr}",
            )
            self.assertIn("PASS", proc.stdout)

    def test_rust_offline_differential_replay_empty_cargo_home(self) -> None:
        with tempfile.TemporaryDirectory(prefix="tx_empty_cargo_") as empty_home:
            env = os.environ.copy()
            env["CARGO_HOME"] = empty_home
            env["CARGO_BUILD_JOBS"] = "4"
            proc = subprocess.run(
                [
                    "cargo",
                    "+1.95.0",
                    "test",
                    "--offline",
                    "--locked",
                    "--manifest-path",
                    str(ROOT / "src/net-utils/Cargo.toml"),
                    "--all-features",
                    "--test",
                    "behavior_emulation_115",
                ],
                cwd=str(ROOT),
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=f"stdout:\n{proc.stdout}\nstderr:\n{proc.stderr}")
            self.assertIn("replay_all_115_emulated_transport_vectors ... ok", proc.stdout)


if __name__ == "__main__":
    unittest.main()
