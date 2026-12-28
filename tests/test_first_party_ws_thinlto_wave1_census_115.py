"""Tests for RE-001 first-party workspace ThinLTO Wave-1 census (node #115)."""

from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve()
if (HERE.parents[1] / "RE-001-node115-first-party-ws-thinlto-wave1-census").is_dir():
    PACKET_DIR = HERE.parents[1] / "RE-001-node115-first-party-ws-thinlto-wave1-census"
    REPO_ROOT = HERE.parents[4]
else:
    REPO_ROOT = HERE.parents[1]
    PACKET_DIR = (
        REPO_ROOT
        / "research"
        / "work-items"
        / "RE-001-node115-first-party-ws-thinlto-wave1-census"
    )

VERIFY_SCRIPT = PACKET_DIR / "verify.py"
WINDOWS_PATH = PACKET_DIR / "windows.json"
MANIFEST_PATH = PACKET_DIR / "MANIFEST.sha256"
LIB_SRC = PACKET_DIR / "harness" / "lib_fp" / "src" / "lib.rs"
BIN_SRC = PACKET_DIR / "harness" / "bin_fp" / "src" / "main.rs"


class FirstPartyWsThinLtoWave1Census115Tests(unittest.TestCase):
    def test_verify_self_test_passes(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(VERIFY_SCRIPT), "--self-test"],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)
        self.assertIn("PASS: 53/53 relocation-qualified, 14907 B", proc.stdout)
        self.assertIn("4/4 negative controls rejected", proc.stdout)

    def test_windows_schema_and_pure_first_party_invariants(self) -> None:
        rec = json.loads(WINDOWS_PATH.read_text(encoding="utf-8"))
        self.assertEqual(
            rec["target_binary"]["sha256"],
            "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301",
        )
        sm = rec["summary"]
        self.assertEqual(sm["windows"], 53)
        self.assertEqual(sm["total_bytes"], 14907)
        valid_comps = {
            c["id"]
            for c in json.loads((REPO_ROOT / "research" / "components.json").read_text(encoding="utf-8"))["components"]
        }
        for w in rec["windows"]:
            self.assertIn(w["component"], valid_comps)
            self.assertEqual(w["non_reloc_diffs"], 0)
            self.assertTrue(w["id"].startswith("node115-fp-wst-w1-"))
            self.assertNotIn("dependency", w)

    def test_forbid_unsafe_code_on_sources(self) -> None:
        for p in (LIB_SRC, BIN_SRC):
            src = p.read_text(encoding="utf-8")
            self.assertIn("#![forbid(unsafe_code)]", src)
            self.assertNotIn("unsafe {", src)

    def test_manifest_sha256_valid(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-node115-first-party-ws-thinlto-wave1-census/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/bin_fp/Cargo.toml', 'harness/bin_fp/src/main.rs', 'harness/lib_fp/Cargo.toml', 'harness/lib_fp/src/lib.rs', 'licenses.json', 'verify.py', 'windows.json'])
        proc = subprocess.run(
            ["sha256sum", "-c", str(MANIFEST_PATH)],
            cwd=PACKET_DIR,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr or proc.stdout)


if __name__ == "__main__":
    unittest.main()
