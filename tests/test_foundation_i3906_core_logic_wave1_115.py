"""Tests for RE-001-i3906-foundation-core-logic-wave1 (Issue #3906, node #115)."""
from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
PACKET_DIR = REPO_ROOT / "research/work-items/RE-001-i3906-foundation-core-logic-wave1"
sys.path.insert(0, str(REPO_ROOT / "tools"))

import byte_progress  # noqa: E402
from elf_index import sections  # noqa: E402
import verify_packets  # noqa: E402


class TestFoundationCoreLogicWave1115(unittest.TestCase):
    def test_manifest_integrity(self) -> None:
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET_DIR / "MANIFEST.sha256").read_text().splitlines() if line.strip()), ['README.md', 'bodies.bin', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/main.rs', 'records.json', 'verify.py'])
        rows = verify_packets.parse_manifest(PACKET_DIR / "MANIFEST.sha256")
        self.assertEqual(len(rows), 7)
        for want, rel in rows:
            p = (PACKET_DIR / rel).resolve()
            self.assertTrue(p.is_file(), f"Missing manifest file: {rel}")
            self.assertEqual(hashlib.sha256(p.read_bytes()).hexdigest(), want, f"Digest mismatch for {rel}")

    def test_verify_self_test_and_negative_controls(self) -> None:
        out = subprocess.check_output(
            [sys.executable, "-O", "-B", str(PACKET_DIR / "verify.py"), "--self-test"],
            cwd=REPO_ROOT,
            text=True,
        )
        data = json.loads(out)
        s = data["summary"]
        self.assertEqual(s["window_count"], 5)
        self.assertEqual(s["total_bytes"], 1345)
        self.assertEqual(s["raw_equal_bytes"], 1113)
        self.assertEqual(s["relocation_bytes"], 248)
        self.assertEqual(s["relocation_count"], 62)
        self.assertEqual(s["non_relocation_bytes"], 1097)
        self.assertEqual(s["non_relocation_diffs"], 0)
        neg = data["negative_controls"]
        self.assertEqual(neg["bit_flip_rejected"], 5)
        self.assertEqual(neg["reloc_shift_rejected"], 5)
        self.assertEqual(neg["bad_kind_rejected"], 5)
        self.assertEqual(neg["truncation_rejected"], 5)

    def test_direct_target_comparison_and_exact_fde_extents(self) -> None:
        doc = json.loads((PACKET_DIR / "records.json").read_text(encoding="utf-8"))
        blob = (PACKET_DIR / "bodies.bin").read_bytes()
        img = (REPO_ROOT / "artifacts/node/115/hl-node").read_bytes()
        text = [s for s in sections(img) if s["name"] == ".text"][0]
        for rec in doc["records"]:
            body = blob[rec["source_offset"] : rec["source_offset"] + rec["size"]]
            self.assertEqual(hashlib.sha256(body).hexdigest(), rec["source_body_sha256"])
            t_off = text["offset"] + rec["start"] - text["address"]
            tgt = img[t_off : t_off + rec["size"]]
            self.assertEqual(hashlib.sha256(tgt).hexdigest(), rec["target_body_sha256"])
            cmp = byte_progress.compare(body, tgt, rec["relocations"])
            self.assertTrue(cmp["relocation_qualified"])
            self.assertEqual(cmp["non_relocation_difference_offsets"], [])


if __name__ == "__main__":
    unittest.main()
