"""Verification tests for RE-015-i3909-cross-cgu-codec-placements (node #115 constants)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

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
PACKET = ROOT / "research/work-items/RE-015-i3909-cross-cgu-codec-placements"


class ConstantsCrossCguCodecPlacementsTests(unittest.TestCase):
    def test_manifest_sha256_and_forbid_unsafe(self) -> None:
        manifest = PACKET / "MANIFEST.sha256"
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-015-i3909-cross-cgu-codec-placements/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/bin/chain_ser.rs', 'harness/src/main.rs', 'linked-code.bin', 'linked-comparison.json', 'offline.log', 'predictions.json', 'rebuild.py'])
        lines = [ln.strip() for ln in manifest.read_text(encoding="utf-8").splitlines() if ln.strip()]
        self.assertGreaterEqual(len(lines), 9)
        for ln in lines:
            expected, rel = ln.split(None, 1)
            p = PACKET / rel
            self.assertTrue(p.is_file(), f"missing {rel}")
            actual = hashlib.sha256(p.read_bytes()).hexdigest()
            self.assertEqual(actual, expected, f"sha256 mismatch for {rel}")
        for rs in (PACKET / "harness/src/main.rs", PACKET / "harness/src/bin/chain_ser.rs"):
            self.assertIn("#![forbid(unsafe_code)]", rs.read_text(encoding="utf-8"))

    def test_committed_check_and_negative_controls(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(PACKET / "rebuild.py"), "--check"],
            cwd=str(ROOT),
            check=True,
            capture_output=True,
            text=True,
        )
        summary = json.loads(proc.stdout)
        self.assertEqual(summary["windows_processed"], 29)
        self.assertEqual(summary["total_bytes"], 18810)
        self.assertEqual(summary["raw_equal_bytes_after"], 18810)
        self.assertEqual(summary["newly_raw_equal_windows"], 29)
        self.assertEqual(summary["partial_windows_remaining"], 0)
        self.assertEqual(summary["placed_relocations"], 153)
        self.assertEqual(summary["residual_relocations"], 0)
        neg = summary["negative_controls"]
        self.assertEqual(neg["reversibility_windows_verified"], 29)
        self.assertEqual(neg["plus8_shift_controls_failed"], 153)
        self.assertEqual(neg["one_bit_corruption_controls_failed"], 29)
        self.assertGreater(neg["alt_helper_controls_failed"], 1000)
        self.assertGreater(neg["table_and_block_swap_controls_failed"], 100)

    def test_staged_byte_progress_load_coverage(self) -> None:
        sys.path.insert(0, str(ROOT / "tools"))
        import byte_progress

        comp_doc = json.loads((ROOT / "research/components.json").read_text(encoding="utf-8"))
        bw = _load_sharded_registry(ROOT)
        comp = json.loads((PACKET / "linked-comparison.json").read_text(encoding="utf-8"))
        packet_rel = str(PACKET.relative_to(ROOT))
        bw["evidence_sha256"][f"{packet_rel}/linked-code.bin"] = hashlib.sha256(
            (PACKET / "linked-code.bin").read_bytes()
        ).hexdigest()
        bw["evidence_sha256"][f"{packet_rel}/linked-comparison.json"] = hashlib.sha256(
            (PACKET / "linked-comparison.json").read_bytes()
        ).hexdigest()

        by_id = {w["id"]: i for i, w in enumerate(bw["windows"])}
        for rec in comp["records"]:
            idx = by_id[rec["id"]]
            orig = bw["windows"][idx]
            updated = dict(orig)
            if "prior_candidate" not in updated and updated.get("relocations") is not None:
                updated["prior_candidate"] = {
                    "source": orig["source"],
                    "evidence": orig["evidence"],
                    "relocations": orig["relocations"],
                }
            updated["source"] = {
                "path": f"{packet_rel}/linked-code.bin",
                "encoding": "binary",
                "offset": rec["source_offset"],
                "body_sha256": rec["source_body_sha256"],
            }
            updated["evidence"] = f"{packet_rel}/linked-comparison.json"
            updated["relocations"] = None
            bw["windows"][idx] = updated

        stage_path = ROOT / "work/i3909/_unittest_stage_b2.json"
        stage_path.parent.mkdir(parents=True, exist_ok=True)
        stage_path.write_text(json.dumps(bw), encoding="utf-8")
        try:
            cov = byte_progress.load_coverage(ROOT, stage_path, comp_doc["components"])
            cc = cov["components"]["constants"]
            self.assertGreaterEqual(cc["raw_equal_windows"], len(comp["records"]))
            staged = [bw["windows"][by_id[rec["id"]]] for rec in comp["records"]]
            self.assertTrue(all("dependency" not in w and w["relocations"] is None for w in staged))
            self.assertEqual(cc["equal_non_relocation_bytes"], cc["non_relocation_bytes"])
        finally:
            stage_path.unlink(missing_ok=True)


if __name__ == "__main__":
    unittest.main()
