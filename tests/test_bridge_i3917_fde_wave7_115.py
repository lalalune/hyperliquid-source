"""Verification tests for RE-011-i3917-bridge-fde-wave7 (Node #115 bridge FDE Wave 7)."""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET_DIR = ROOT / "research" / "work-items" / "RE-011-i3917-bridge-fde-wave7"
TARGET_REL = "artifacts/node/115/hl-node"
TARGET_SHA = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

if str(ROOT / "tools") not in sys.path:
    sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402


class TestBridgeI3917FdeWave7115(unittest.TestCase):
    def test_manifest_and_comparison_integrity(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-011-i3917-bridge-fde-wave7/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bridge_w7_harness/Cargo.lock', 'bridge_w7_harness/Cargo.toml', 'bridge_w7_harness/base_stub/Cargo.toml', 'bridge_w7_harness/base_stub/src/lib.rs', 'bridge_w7_harness/main_stub/Cargo.toml', 'bridge_w7_harness/main_stub/src/bin/w7_split.rs', 'comparison.json', 'placed.bin', 'unlinked.bin', 'verify.py'])
        manifest_path = PACKET_DIR / "MANIFEST.sha256"
        self.assertTrue(manifest_path.is_file(), f"Missing {manifest_path}")
        lines = [ln.strip() for ln in manifest_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
        self.assertGreaterEqual(len(lines), 10)
        for line in lines:
            expected_sha, rel_name = line.split(None, 1)
            fpath = PACKET_DIR / rel_name
            self.assertTrue(fpath.is_file(), f"Missing manifest file {fpath}")
            actual_sha = hashlib.sha256(fpath.read_bytes()).hexdigest()
            self.assertEqual(actual_sha, expected_sha, f"SHA-256 mismatch on {rel_name}")

        comp = json.loads((PACKET_DIR / "comparison.json").read_text(encoding="utf-8"))
        self.assertEqual(comp["packet"], "RE-011-i3917-bridge-fde-wave7")
        self.assertEqual(comp["component"], "bridge")
        self.assertEqual(comp["issue"], 3917)
        self.assertEqual(comp["target"], TARGET_REL)
        self.assertEqual(comp["target_sha256"], TARGET_SHA)
        summary = comp["summary"]
        self.assertEqual(summary["window_count"], 7)
        self.assertEqual(summary["total_bytes"], 2883)
        self.assertEqual(summary["total_raw_equal_bytes"], 2840)
        self.assertEqual(summary["raw_equal_windows"], 3)
        self.assertEqual(summary["relocations_placed"], 44)
        self.assertEqual(summary["relocations_remaining"], 12)
        self.assertEqual(summary["non_reloc_diffs"], 0)
        self.assertEqual(
            hashlib.sha256((PACKET_DIR / "placed.bin").read_bytes()).hexdigest(),
            summary["placed_bin_sha256"],
        )
        self.assertEqual(
            hashlib.sha256((PACKET_DIR / "unlinked.bin").read_bytes()).hexdigest(),
            summary["unlinked_bin_sha256"],
        )

        for rs_rel in (
            "bridge_w7_harness/base_stub/src/lib.rs",
            "bridge_w7_harness/main_stub/src/bin/w7_split.rs",
        ):
            src = (PACKET_DIR / rs_rel).read_text(encoding="utf-8")
            self.assertIn("#![forbid(unsafe_code)]", src)
            self.assertNotIn("unsafe ", src)
        self.assertNotIn("python_version", comp)

        reg = byte_progress.load_registry(ROOT)
        existing = [
            (w["start"], w["end"], w["id"])
            for w in reg["windows"]
            if w.get("target") == "node115" and not w["id"].startswith("node115-i3917-bridge-w7-")
        ]
        for r in comp["records"]:
            rs, re_ = r["start"], r["end"]
            for es, ee, eid in existing:
                if (es, ee) == (rs, re_):
                    continue
                self.assertTrue(re_ <= es or rs >= ee, f"{r['id']} overlaps {eid}")

    def test_verify_script_reproduces_byte_identically(self) -> None:
        proc = subprocess.run(
            [sys.executable, "-O", str(PACKET_DIR / "verify.py"), "--test-rust"],
            cwd=str(ROOT),
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, f"verify.py failed:\n{proc.stdout}\n{proc.stderr}")
        self.assertIn(
            "7 FDEs, 2840/2883 B (98.51% raw-equal), 44/56 relocs placed, 3/7 100% raw-equal, 0 diffs",
            proc.stdout,
        )


if __name__ == "__main__":
    unittest.main()
