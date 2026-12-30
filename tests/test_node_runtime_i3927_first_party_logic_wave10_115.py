"""Tests for RE-012-i3927-node-runtime-first-party-logic-wave10 (Issue #3927, node #115)."""
from __future__ import annotations

import hashlib
import importlib.util
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET_DIR = ROOT / "research/work-items/RE-012-i3927-node-runtime-first-party-logic-wave10"
sys.path.insert(0, str(ROOT / "tools"))

import byte_progress  # noqa: E402
from elf_index import sections  # noqa: E402
import verify_packets  # noqa: E402


def load_verify():
    spec = importlib.util.spec_from_file_location("nr_i3927_w10_verify", PACKET_DIR / "verify.py")
    if spec is None or spec.loader is None:
        raise RuntimeError("Failed to load RE-012-i3927-node-runtime-first-party-logic-wave10/verify.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestNodeRuntimeI3927FirstPartyLogicWave10115(unittest.TestCase):
    def test_manifest_integrity(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-i3927-node-runtime-first-party-logic-wave10/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/dep/Cargo.toml', 'harness/dep/src/lib.rs', 'harness/src/main.rs', 'placed.bin', 'records.json', 'verify.py'])
        rows = verify_packets.parse_manifest(PACKET_DIR / "MANIFEST.sha256")
        self.assertGreaterEqual(len(rows), 10)
        for want, rel in rows:
            p = (PACKET_DIR / rel).resolve()
            self.assertTrue(p.is_file(), f"Missing manifest file: {rel}")
            self.assertEqual(hashlib.sha256(p.read_bytes()).hexdigest(), want, f"Digest mismatch for {rel}")

    def test_self_test_zero_peeking_placement_and_negative_controls(self) -> None:
        out = subprocess.check_output(
            [sys.executable, "-O", "-B", str(PACKET_DIR / "verify.py"), "--self-test"],
            cwd=ROOT,
            text=True,
        )
        doc = json.loads(out)
        self.assertEqual(doc["target_sha256"], "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301")
        s = doc["summary"]
        self.assertEqual(s["window_count"], 48)
        self.assertEqual(s["total_bytes"], 19396)
        self.assertEqual(s["non_relocation_bytes"], 17116)
        self.assertEqual(s["non_relocation_diffs"], 0)
        self.assertEqual(s["total_relocations"], 570)
        self.assertEqual(s["placed_relocations"], 465)
        self.assertEqual(s["surviving_relocations"], 105)
        self.assertEqual(s["raw_equal_windows"], 18)
        self.assertEqual(s["raw_equal_window_bytes"], 8524)
        self.assertGreaterEqual(s["placed_raw_equal_bytes"], 19014)

        neg = doc["negative_controls"]
        self.assertEqual(neg["bitflip_rejected"], 48)
        self.assertEqual(neg["reloc_shift_plus8_rejected"], 465)
        self.assertEqual(neg["window_start_shift_plus4_rejected"], 48)
        self.assertEqual(neg["bad_kind_rejected"], 48)
        self.assertEqual(neg["truncation_rejected"], 48)

    def test_direct_target_comparison_and_staged_coverage(self) -> None:
        mod = load_verify()
        bodies = (PACKET_DIR / "bodies.bin").read_bytes()
        placed, doc, delta = mod.verify_and_build_records(ROOT, bodies)
        rec_bytes = (json.dumps(doc, indent=2) + "\n").encode("utf-8")
        self.assertEqual(placed, (PACKET_DIR / "placed.bin").read_bytes())
        self.assertEqual(rec_bytes, (PACKET_DIR / "records.json").read_bytes())

        img = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        text = [s for s in sections(img) if s["name"] == ".text"][0]
        for rec in doc["records"]:
            body = placed[rec["placed_offset"] : rec["placed_offset"] + rec["size"]]
            self.assertEqual(hashlib.sha256(body).hexdigest(), rec["placed_body_sha256"])
            t_off = text["offset"] + rec["start"] - text["address"]
            tgt = img[t_off : t_off + rec["size"]]
            self.assertEqual(hashlib.sha256(tgt).hexdigest(), rec["target_body_sha256"])
            cmp = byte_progress.compare(body, tgt, rec["relocations"])
            self.assertTrue(cmp["relocation_qualified"])
            self.assertEqual(cmp["non_relocation_difference_offsets"], [])

        cov = mod.stage_check(ROOT, placed, rec_bytes, delta)
        nr = cov["components"]["node-runtime"]
        self.assertGreaterEqual(nr["windows"], 48)
        self.assertGreaterEqual(nr["bytes"], 19396)
        by_id = {w["id"]: w for w in cov["windows"]}
        for rec in doc["records"]:
            self.assertIn(rec["id"], by_id)
            self.assertTrue(by_id[rec["id"]]["relocation_qualified"])
            if rec["raw_equal"]:
                self.assertTrue(by_id[rec["id"]]["raw_equal"])


if __name__ == "__main__":
    unittest.main()
