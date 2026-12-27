"""Verification and negative controls for RE-001-i3914-l1-shared-relocations (Issue #3914)."""

from __future__ import annotations

import copy
import hashlib
import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path

def _load_sharded_registry(root_path, reg_path="research/byte-windows.json"):
    import sys as _sys
    from pathlib import Path as _Path
    _root = _Path(root_path).resolve()
    _tools = str(_root / "tools")
    if _tools not in _sys.path:
        _sys.path.insert(0, _tools)
    import byte_progress as _bp
    return _bp.load_registry(_root, reg_path)


ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-i3914-l1-shared-relocations"
sys.path.insert(0, str(ROOT / "tools"))

import byte_progress  # noqa: E402
from elf_index import sections  # noqa: E402
import verify_packets  # noqa: E402


def _load_rebuild():
    spec = importlib.util.spec_from_file_location("l1_shared_i3914_reloc_rebuild", PACKET / "rebuild.py")
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


class L1SharedI3914Relocations115Tests(unittest.TestCase):
    def test_manifest_and_blind_derivation_match(self) -> None:
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()), ['README.md', 'comparison.json', 'offline.log', 'placed.bin', 'rebuild.py', 'rejected.bin'])
        manifest_entries = verify_packets.parse_manifest(PACKET / "MANIFEST.sha256")
        self.assertGreaterEqual(len(manifest_entries), 6)
        for digest, rel in manifest_entries:
            actual = hashlib.sha256((PACKET / rel).read_bytes()).hexdigest()
            self.assertEqual(actual, digest, rel)

        mod = _load_rebuild()
        placed_bytes, rejected_bytes, comparison, _delta = mod.run_placement(
            ROOT, ROOT / "research/byte-windows.json"
        )
        self.assertEqual(placed_bytes, (PACKET / "placed.bin").read_bytes())
        self.assertEqual(rejected_bytes, (PACKET / "rejected.bin").read_bytes())
        expected_comp = json.loads((PACKET / "comparison.json").read_text(encoding="utf-8"))
        self.assertEqual(comparison, expected_comp)

        s = comparison["summary"]
        self.assertEqual(s["baseline_l1_shared_reloc_windows"], 77)
        self.assertEqual(s["upgraded_windows"], 77)
        self.assertEqual(s["newly_full_raw_equal_windows"], 44)
        self.assertEqual(s["rejected_predictions"], 0)
        self.assertEqual(s["placed_slots"], s["proposed_slots"])
        self.assertEqual(s["placed_slots"], 248)

    def test_reversibility_and_negative_controls(self) -> None:
        comp = json.loads((PACKET / "comparison.json").read_text(encoding="utf-8"))
        placed_bin = (PACKET / "placed.bin").read_bytes()
        rejected_bin = (PACKET / "rejected.bin").read_bytes()
        blob = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        text = next(s for s in sections(blob) if s["name"] == ".text")

        full_raw = 0
        for rec in comp["records"]:
            s, e = rec["start"], rec["end"]
            n = rec["size"]
            self.assertEqual(n, e - s)
            placed = placed_bin[rec["source_offset"] : rec["source_offset"] + n]
            self.assertEqual(hashlib.sha256(placed).hexdigest(), rec["source_body_sha256"])

            tbytes = blob[text["offset"] + s - text["address"] : text["offset"] + e - text["address"]]
            self.assertEqual(hashlib.sha256(tbytes).hexdigest(), rec["target_body_sha256"])

            # Reversibility: zeroing placed slots must recover exact unlinked prior_candidate body
            reverted = bytearray(placed)
            for slot in rec["placed_relocations"]:
                o = slot["offset"]
                reverted[o : o + 4] = b"\x00\x00\x00\x00"
            self.assertEqual(hashlib.sha256(bytes(reverted)).hexdigest(), rec["prior_source_body_sha256"])

            # Negative control: shifted copy in rejected.bin must fail target match
            rej = rejected_bin[rec["rejected_offset"] : rec["rejected_offset"] + n]
            self.assertEqual(hashlib.sha256(rej).hexdigest(), rec["rejected_body_sha256"])
            self.assertNotEqual(rej, placed)
            self.assertNotEqual(rej, tbytes)

            # Negative control: 1-bit flip must fail
            flipped = bytearray(placed)
            flipped[0] ^= 0x01
            self.assertNotEqual(hashlib.sha256(bytes(flipped)).hexdigest(), rec["source_body_sha256"])

            # Non-relocation bytes must match target 100%
            surv = {sr["offset"] + k for sr in rec["relocations"] for k in range(4)}
            for i in range(n):
                if i not in surv:
                    self.assertEqual(placed[i], tbytes[i], f"{rec['id']}+{i}")

            if rec["full_raw_equal"]:
                full_raw += 1
                self.assertEqual(rec["relocations"], [])
                self.assertEqual(rec["source_body_sha256"], rec["target_body_sha256"])

        self.assertEqual(full_raw, 44)

    def test_staged_coverage_and_post_merge_idempotency(self) -> None:
        mod = _load_rebuild()
        placed_bytes, rejected_bytes, comparison, delta = mod.run_placement(
            ROOT, ROOT / "research/byte-windows.json"
        )
        comp_bytes = (json.dumps(comparison, indent=2, sort_keys=False) + "\n").encode("utf-8")
        delta["evidence_sha256"] = {
            f"{mod.PACKET_REL}/comparison.json": hashlib.sha256(comp_bytes).hexdigest(),
            f"{mod.PACKET_REL}/placed.bin": hashlib.sha256(placed_bytes).hexdigest(),
        }

        bw = _load_sharded_registry(ROOT)
        components = json.loads((ROOT / "research/components.json").read_text(encoding="utf-8"))["components"]
        staged = copy.deepcopy(bw)
        staged["evidence_sha256"].update(delta["evidence_sha256"])
        by_id = {w["id"]: i for i, w in enumerate(staged["windows"])}
        for w in delta["windows"]:
            self.assertIn(w["id"], by_id, f"Expected existing window {w['id']}")
            staged["windows"][by_id[w["id"]]] = w

        with tempfile.TemporaryDirectory(dir=ROOT / "work") as td:
            tmp_reg = Path(td) / "staged-bw.json"
            tmp_reg.write_text(json.dumps(staged), encoding="utf-8")
            cov = byte_progress.load_coverage(ROOT, str(tmp_reg.relative_to(ROOT)), components)
            l1s = cov["components"]["l1-shared"]
            self.assertGreaterEqual(l1s["raw_equal_windows"], 46)

            # Post-merge idempotency: running placement on already-upgraded registry must match verbatim
            p2, r2, c2, _d2 = mod.run_placement(ROOT, tmp_reg)
            self.assertEqual(p2, placed_bytes)
            self.assertEqual(r2, rejected_bytes)
            self.assertEqual(c2, comparison)


if __name__ == "__main__":
    unittest.main()
