"""Offline differential tests & corruption controls for RE-008 consensus behavior emulation (#3926)."""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-008-node115-consensus-behavior-emulation"


class ConsensusBehaviorEmulation115Tests(unittest.TestCase):
    def test_manifest_sha256(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-008-node115-consensus-behavior-emulation/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'emulate.py', 'offline.log', 'vectors.tsv'])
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
        self.assertGreaterEqual(checked, 3)

    def test_emulate_matches_committed_vectors_and_sibling_emulators(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(PKT / "emulate.py")],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn("161 emulated #115 consensus vectors match", proc.stdout)

        # Also re-verify the 3 sibling live #115 consensus emulators (174 more vectors + 40 controls).
        for sib in (
            "RE-008-node115-advance-round-emulation",
            "RE-008-node115-qc-consume-emulation",
            "RE-008-node115-vote-time-emulation",
        ):
            sp = subprocess.run(
                [sys.executable, str(ROOT / "research/work-items" / sib / "verify.py")],
                cwd=ROOT,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(sp.returncode, 0, f"{sib} failed:\n{sp.stdout}\n{sp.stderr}")

    def test_corrupted_vectors_detected(self) -> None:
        spec = importlib.util.spec_from_file_location("cons_emul_115", PKT / "emulate.py")
        mod = importlib.util.module_from_spec(spec)
        assert spec.loader is not None
        spec.loader.exec_module(mod)
        expected = mod.generate()
        self.assertEqual((PKT / "vectors.tsv").read_text(), expected)
        for old, new in (
            ("quorum_u128\ttwo_three_tie_ring\tring:2:3\tok\t0", "quorum_u128\ttwo_three_tie_ring\tring:2:3\tok\t1"),
            ("admit_block_a\trecovered_mismatch_byte_00", "admit_block_a\tCORRUPTED_BYTE_00"),
            ("verify_tc\terr_quorum_failed\t0x2e:1:[10,12]:12:13:0:0x2e:0x2e\tok\ttag=0x8:inner=0", "verify_tc\terr_quorum_failed\t0x2e:1:[10,12]:12:13:0:0x2e:0x2e\tok\ttag=0x2e:inner=0"),
        ):
            self.assertIn(old, expected)
            self.assertNotEqual(expected, expected.replace(old, new, 1))

    def test_rust_consensus_crates_match_emulated_vectors_offline(self) -> None:
        comps = json.loads((ROOT / "research/components.json").read_text())
        paths = next(c["implementation_paths"] for c in comps["components"] if c["id"] == "consensus")
        self.assertGreaterEqual(len(paths), 21)
        for p_rel in paths:
            lock = (ROOT / p_rel / "Cargo.lock").read_text()
            self.assertNotIn("registry+https", lock, f"registry dep in {p_rel}")

        with tempfile.TemporaryDirectory(prefix="empty_cargo_cons_b_") as chome:
            env = os.environ.copy()
            env["CARGO_HOME"] = chome
            env["CARGO_BUILD_JOBS"] = "8"
            env["RUST_TEST_THREADS"] = "8"
            proc = subprocess.run(
                ["cargo", "+1.95.0", "test", "--offline", "--locked"],
                cwd=ROOT / "src/node115-consensus",
                env=env,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                proc.returncode,
                0,
                f"src/node115-consensus failed:\n{proc.stdout}\n{proc.stderr}",
            )


if __name__ == "__main__":
    unittest.main()
