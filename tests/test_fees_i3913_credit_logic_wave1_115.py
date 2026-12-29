"""Tests for RE-004-i3913-fees-credit-logic-wave1 (Issue #3913, node #115)."""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
PACKET_DIR = (
    REPO_ROOT / "research" / "work-items" / "RE-004-i3913-fees-credit-logic-wave1"
)
sys.path.insert(0, str(REPO_ROOT / "tools"))
import byte_progress  # noqa: E402
import verify_packets  # noqa: E402


def setUpModule():
    # The FDE index is generated, untracked output; a fresh checkout has none.
    if not (REPO_ROOT / 'work/index/node-115-fde.tsv').is_file():
        subprocess.run([sys.executable, 'tools/fde_extents.py', '--release', '115'],
                       cwd=REPO_ROOT, check=True, capture_output=True)


class TestFeesCreditLogicWave1115(unittest.TestCase):
    def test_manifest_and_forbid_unsafe(self) -> None:
        manifest = PACKET_DIR / "MANIFEST.sha256"
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-004-i3913-fees-credit-logic-wave1/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/credit_stubs/Cargo.toml', 'harness/credit_stubs/src/lib.rs', 'harness/fees_credit/Cargo.toml', 'harness/fees_credit/src/lib.rs', 'records.json', 'verify.py'])
        rows = verify_packets.parse_manifest(manifest)
        self.assertGreaterEqual(len(rows), 8)
        for want, rel in rows:
            target = (PACKET_DIR / rel).resolve()
            self.assertTrue(target.is_file(), f"Missing manifest file: {rel}")
            self.assertEqual(
                hashlib.sha256(target.read_bytes()).hexdigest(),
                want,
                f"Digest mismatch for {rel}",
            )
        for rs in sorted((PACKET_DIR / "harness").rglob("*.rs")):
            self.assertIn("#![forbid(unsafe_code)]", rs.read_text(encoding="utf-8"))

    def test_verify_self_test_and_committed_records(self) -> None:
        out = subprocess.check_output(
            [
                sys.executable,
                "-B",
                str(PACKET_DIR / "verify.py"),
                "--self-test",
            ],
            cwd=REPO_ROOT,
            text=True,
        )
        data = json.loads(out)
        summary = data["summary"]
        self.assertEqual(summary["window_count"], 2)
        self.assertEqual(summary["total_bytes"], 694)
        self.assertEqual(summary["raw_equal_bytes"], 628)
        self.assertEqual(summary["relocation_bytes"], 80)
        self.assertEqual(summary["relocation_count"], 20)
        self.assertEqual(summary["non_relocation_diffs"], 0)
        neg = data["negative_controls"]
        self.assertEqual(neg["bit_flip_rejected"], 2)
        self.assertEqual(neg["reloc_shift_rejected"], 2)
        self.assertEqual(neg["bad_kind_rejected"], 2)
        self.assertEqual(neg["truncation_rejected"], 2)

    def test_direct_target_comparison(self) -> None:
        doc = json.loads((PACKET_DIR / "records.json").read_text(encoding="utf-8"))
        blob = (PACKET_DIR / "bodies.bin").read_bytes()
        img = (REPO_ROOT / "artifacts" / "node" / "115" / "hl-node").read_bytes()
        from elf_index import sections

        text = [s for s in sections(img) if s["name"] == ".text"][0]
        for rec in doc["records"]:
            body = blob[rec["source_offset"] : rec["source_offset"] + rec["size"]]
            self.assertEqual(
                hashlib.sha256(body).hexdigest(), rec["source_body_sha256"]
            )
            t_off = text["offset"] + rec["start"] - text["address"]
            tgt = img[t_off : t_off + rec["size"]]
            cmp = byte_progress.compare(body, tgt, rec["relocations"])
            self.assertTrue(cmp["relocation_qualified"])
            self.assertEqual(cmp["non_relocation_difference_offsets"], [])


if __name__ == "__main__":
    unittest.main()
