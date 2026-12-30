"""Tests for RE-001-i3913-fees-expecting-and-business-refs (Issue #3913, node #115)."""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
PACKET_DIR = (
    REPO_ROOT
    / "research"
    / "work-items"
    / "RE-001-i3913-fees-expecting-and-business-refs"
)
sys.path.insert(0, str(REPO_ROOT / "tools"))
import byte_progress  # noqa: E402
import verify_packets  # noqa: E402


def setUpModule():
    # The FDE index is generated, untracked output; a fresh checkout has none.
    if not (REPO_ROOT / 'work/index/node-115-fde.tsv').is_file():
        subprocess.run([sys.executable, 'tools/fde_extents.py', '--release', '115'],
                       cwd=REPO_ROOT, check=True, capture_output=True)


class TestFeesExpectingAndBusinessRefs115(unittest.TestCase):
    def test_manifest_and_deterministic_check(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-i3913-fees-expecting-and-business-refs/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'comparison.json', 'offline.log', 'placed.bin', 'previous.json', 'rebuild.py'])
        manifest = PACKET_DIR / "MANIFEST.sha256"
        rows = verify_packets.parse_manifest(manifest)
        self.assertGreaterEqual(len(rows), 5)
        for want, rel in rows:
            target = (PACKET_DIR / rel).resolve()
            self.assertTrue(target.is_file(), f"Missing manifest file: {rel}")
            self.assertEqual(
                hashlib.sha256(target.read_bytes()).hexdigest(),
                want,
                f"Digest mismatch for {rel}",
            )

        # Deterministic offline check against committed previous.json (works both before and after registry merge)
        prev_entries = json.loads((PACKET_DIR / "previous.json").read_text(encoding="utf-8"))
        self.assertEqual(len(prev_entries), 73)
        tmp_reg = REPO_ROOT / "work" / "i3913" / "test-check-base.json"
        tmp_reg.parent.mkdir(parents=True, exist_ok=True)
        # Materialize the sharded registry: rebuild.py reads --registry with json.loads.
        cur_reg = byte_progress.load_registry(REPO_ROOT)
        by_id = {w["id"]: i for i, w in enumerate(cur_reg["windows"])}
        for old_w in prev_entries:
            cur_reg["windows"][by_id[old_w["id"]]] = old_w
        tmp_reg.write_text(json.dumps(cur_reg) + "\n", encoding="utf-8")

        subprocess.check_call(
            [
                sys.executable,
                "-B",
                str(PACKET_DIR / "rebuild.py"),
                "--registry",
                str(tmp_reg),
                "--check",
            ],
            cwd=REPO_ROOT,
        )

    def test_reversibility_raw_equal_and_negative_controls(self) -> None:
        comp = json.loads((PACKET_DIR / "comparison.json").read_text(encoding="utf-8"))
        placed_blob = (PACKET_DIR / "placed.bin").read_bytes()
        prev_entries = json.loads((PACKET_DIR / "previous.json").read_text(encoding="utf-8"))
        elf_bytes = (REPO_ROOT / "artifacts" / "node" / "115" / "hl-node").read_bytes()

        from elf_index import sections

        text = [s for s in sections(elf_bytes) if s["name"] == ".text"][0]

        summary = comp["summary"]
        self.assertEqual(summary["windows_placed"], 73)
        self.assertEqual(summary["raw_equal_windows_after"], 73)
        self.assertEqual(summary["total_bytes"], 2051)
        self.assertEqual(summary["raw_equal_bytes_after"], 2051)
        self.assertEqual(summary["placed_relocations"], 76)
        self.assertEqual(summary["residual_relocations"], 0)
        self.assertEqual(summary["ambiguous_windows_left_open"], 3)
        self.assertGreaterEqual(summary["negative_controls_verified"], 300)

        for rec, prior in zip(comp["records"], prev_entries):
            self.assertEqual(rec["id"], prior["id"])
            self.assertEqual(rec["relocations"], [])
            off = rec["source_offset"]
            ln = rec["bytes"]
            placed = placed_blob[off : off + ln]
            self.assertEqual(
                hashlib.sha256(placed).hexdigest(), rec["source_body_sha256"]
            )

            # Check raw-equal directly against hl-node .text
            t_off = text["offset"] + rec["start"] - text["address"]
            target = elf_bytes[t_off : t_off + ln]
            res = byte_progress.compare(placed, target, [])
            self.assertTrue(res["raw_equal"], f"{rec['id']} not raw-equal")

            # Reverse every placed field and prove exact recovery of archived compiler bytes
            rev = bytearray(placed)
            for pl in rec["placed_fields"]:
                p_off = pl["offset"]
                rev[p_off : p_off + 4] = b"\x00\x00\x00\x00"
            self.assertEqual(
                hashlib.sha256(bytes(rev)).hexdigest(),
                rec["prior_body_sha256"],
                f"Reversal failed for {rec['id']}",
            )

            # Negative control: single-bit corruption must fail raw-equal
            corrupted = bytearray(placed)
            corrupted[0] ^= 0x01
            self.assertFalse(byte_progress.compare(bytes(corrupted), target, [])["raw_equal"])


if __name__ == "__main__":
    unittest.main()
