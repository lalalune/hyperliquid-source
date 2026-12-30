import hashlib
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-010-node115-action-wire-behavior-emulation"


class ActionWireBehaviorEmulation115Test(unittest.TestCase):
    def test_manifest_sha256(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-010-node115-action-wire-behavior-emulation/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'emulate.py', 'offline.log', 'vectors.tsv'])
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

    def test_emulate_live_and_negative_corruption_control(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(PKT / "emulate.py")],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=True,
        )
        self.assertIn("OK: 772 emulated #115 action-wire vectors match", proc.stdout)

        # Negative corruption control: tamper one vector digest in an isolated copy of emulate.py + vectors.tsv
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            (td_path / "emulate.py").write_text(
                (PKT / "emulate.py").read_text().replace("HERE.parents[2]", f"Path({str(ROOT)!r})")
            )
            bad_lines = (PKT / "vectors.tsv").read_text().splitlines()
            self.assertGreater(len(bad_lines), 700)
            bad_lines[-1] = bad_lines[-1].replace("outer=0xf", "outer=0xe")
            (td_path / "vectors.tsv").write_text("\n".join(bad_lines) + "\n")
            bad = subprocess.run(
                [sys.executable, str(td_path / "emulate.py")],
                cwd=ROOT,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(bad.returncode, 0, "corrupted vectors.tsv must fail")
            self.assertIn("MISMATCH", bad.stderr + bad.stdout)

    def test_rust_action_wire_replays_all_772_vectors_offline(self) -> None:
        with tempfile.TemporaryDirectory() as cargo_home:
            env = dict(os.environ)
            env["CARGO_HOME"] = cargo_home
            proc = subprocess.run(
                [
                    "cargo",
                    "+1.95.0",
                    "test",
                    "--offline",
                    "--locked",
                    "--manifest-path",
                    str(ROOT / "src/action-wire/Cargo.toml"),
                    "--test",
                    "behavior_emulation_115",
                ],
                cwd=ROOT,
                env=env,
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertIn("replays_all_772_emulated_node115_action_wire_vectors ... ok", proc.stdout)


if __name__ == "__main__":
    unittest.main()
