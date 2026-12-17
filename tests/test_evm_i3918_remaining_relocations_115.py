"""Tests for RE-011-i3918-evm-remaining-relocations (Node #115 first-party evm, Refs #3918)."""

from __future__ import annotations

import copy
import hashlib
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


REPO_ROOT = Path(__file__).resolve().parents[1]
PACKET_DIR = REPO_ROOT / "research" / "work-items" / "RE-011-i3918-evm-remaining-relocations"

sys.path.insert(0, str(REPO_ROOT / "tools"))
sys.path.insert(0, str(PACKET_DIR))

import byte_progress as bp  # noqa: E402
import rebuild  # noqa: E402
import verify_packets  # noqa: E402


class TestEvmRemainingRelocations115(unittest.TestCase):
    def test_manifest_integrity(self) -> None:
        entries = verify_packets.parse_manifest(PACKET_DIR / "MANIFEST.sha256")
        self.assertGreaterEqual(len(entries), 6)
        for digest, rel_path in entries:
            target = PACKET_DIR / rel_path
            self.assertTrue(target.is_file(), f"Missing manifest entry: {rel_path}")
            actual = hashlib.sha256(target.read_bytes()).hexdigest()
            self.assertEqual(actual, digest, f"SHA-256 mismatch for {rel_path}")

    def test_deterministic_rebuild_and_negative_controls(self) -> None:
        registry_path = REPO_ROOT / "research" / "byte-windows.json"
        placed_bin, comparison, previous_doc, delta = rebuild.run_placement(
            REPO_ROOT, registry_path
        )
        self.assertEqual((PACKET_DIR / "placed.bin").read_bytes(), placed_bin)
        self.assertEqual(
            (PACKET_DIR / "comparison.json").read_bytes(),
            (json.dumps(comparison, indent=2) + "\n").encode("utf-8"),
        )
        self.assertEqual(
            (PACKET_DIR / "previous.json").read_bytes(),
            (json.dumps(previous_doc, indent=2) + "\n").encode("utf-8"),
        )
        s = comparison["summary"]
        self.assertEqual(s["windows_upgraded"], 58)
        self.assertEqual(s["newly_full_raw_equal_windows"], 25)
        self.assertEqual(s["newly_full_raw_equal_bytes"], 6957)
        self.assertEqual(s["relocations_placed"], 208)
        self.assertEqual(s["raw_equal_gain_bytes"], 815)
        nc = s["negative_controls"]
        self.assertEqual(nc["shift_8_rejected"], 208)
        self.assertEqual(nc["jt_shift_4_rejected"], 4)
        self.assertEqual(nc["bitflip_rejected"], 58)
        self.assertEqual(nc["reversible_verified"], 58)

    def test_staged_byte_progress_and_post_merge_idempotency(self) -> None:
        registry_path = REPO_ROOT / "research" / "byte-windows.json"
        base_reg = _load_sharded_registry(REPO_ROOT, registry_path)
        _placed_bin, _comparison, _previous_doc, delta = rebuild.run_placement(
            REPO_ROOT, registry_path
        )

        staged = copy.deepcopy(base_reg)
        staged["evidence_sha256"].update(delta["evidence_sha256"])
        by_id = {w["id"]: w for w in delta["windows"]}
        replaced = 0
        for i, w in enumerate(staged["windows"]):
            if w["id"] in by_id:
                staged["windows"][i] = by_id[w["id"]]
                replaced += 1
        self.assertEqual(replaced, 58)

        comps = json.loads(
            (REPO_ROOT / "research" / "components.json").read_text(encoding="utf-8")
        )["components"]
        staged_dir = REPO_ROOT / "work" / "i3918"
        staged_dir.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".json", dir=staged_dir, delete=True, encoding="utf-8"
        ) as tmp:
            json.dump(staged, tmp, indent=2)
            tmp.flush()
            staged_path = Path(tmp.name)
            rel_tmp = staged_path.relative_to(REPO_ROOT)

            # Verify full byte_progress.load_coverage on staged registry
            cov = bp.load_coverage(REPO_ROOT, str(rel_tmp), comps)
            evm_cov = cov["components"]["evm"]
            self.assertGreaterEqual(evm_cov["raw_equal_windows"], 25)

            # Verify post-merge idempotency: running rebuild on already-merged registry reproduces identically
            placed2, comp2, _prev2, _delta2 = rebuild.run_placement(REPO_ROOT, staged_path)
            self.assertEqual((PACKET_DIR / "placed.bin").read_bytes(), placed2)
            self.assertEqual(
                (PACKET_DIR / "comparison.json").read_bytes(),
                (json.dumps(comp2, indent=2) + "\n").encode("utf-8"),
            )


if __name__ == "__main__":
    unittest.main()
