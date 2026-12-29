"""Verification and negative controls for RE-007-i3916-risk-relocations (Issue #3916)."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import struct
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
PACKET = ROOT / "research/work-items/RE-007-i3916-risk-relocations"

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress as bp  # noqa: E402
from elf_index import sections  # noqa: E402
import verify_packets  # noqa: E402


def _load_rebuild():
    spec = importlib.util.spec_from_file_location("risk_i3916_reloc_rebuild", PACKET / "rebuild.py")
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


class RiskI3916RelocationsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = _load_rebuild()
        cls.comp = json.loads((PACKET / "comparison.json").read_text(encoding="utf-8"))
        cls.placed = (PACKET / "placed.bin").read_bytes()
        cls.rejected = (PACKET / "rejected.bin").read_bytes()
        cls.target = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        cls.text = next(s for s in sections(cls.target) if s["name"] == ".text")

    def test_manifest_sha256_integrity(self) -> None:
        manifest = PACKET / "MANIFEST.sha256"
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-007-i3916-risk-relocations/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'comparison.json', 'offline.log', 'placed.bin', 'rebuild.py', 'rejected.bin'])
        rows = verify_packets.parse_manifest(manifest)
        self.assertEqual(len(rows), 6)
        for want, rel in rows:
            actual = hashlib.sha256((PACKET / rel).read_bytes()).hexdigest()
            self.assertEqual(actual, want, f"MANIFEST mismatch for {rel}")

    def test_deterministic_rebuild_and_counts(self) -> None:
        placed, rejected, comp, _delta = self.mod.run_placement(ROOT, ROOT / "research/byte-windows.json")
        self.assertEqual(placed, self.placed)
        self.assertEqual(rejected, self.rejected)
        self.assertEqual(comp["summary"], self.comp["summary"])
        self.assertEqual(comp["records"], self.comp["records"])
        s = self.comp["summary"]
        self.assertEqual(s["upgraded_windows"], 402)
        self.assertEqual(s["full_raw_equal_windows"], 254)
        self.assertEqual(s["full_raw_equal_bytes"], 37278)
        self.assertEqual(s["proposed_relocations"], 1163)
        self.assertEqual(s["accepted_relocations"], 1163)
        self.assertEqual(s["rejected_relocations"], 0)
        self.assertEqual(s["raw_equal_byte_gain"], 4596)

    def test_reversibility_shift_and_corruption_controls(self) -> None:
        for rec in self.comp["records"]:
            s, e = rec["start"], rec["end"]
            n = e - s
            off0 = rec["source_offset"]
            pbytes = self.placed[off0 : off0 + n]
            self.assertEqual(bp.digest(pbytes), rec["source_body_sha256"])

            t_off = self.text["offset"] + (s - self.text["address"])
            tbytes = self.target[t_off : t_off + n]
            self.assertEqual(bp.digest(tbytes), rec["target_body_sha256"])

            res = bp.compare(pbytes, tbytes, rec["relocations"])
            self.assertTrue(res["relocation_qualified"], rec["id"])
            if rec["raw_equal"]:
                self.assertEqual(rec["relocations"], [])
                self.assertTrue(res["raw_equal"], rec["id"])
                self.assertEqual(pbytes, tbytes, rec["id"])

            # Reversibility: zeroing all placed 4-byte fields recovers original compiler body
            rev = bytearray(pbytes)
            for slot in rec["placed_relocations"]:
                so = slot["offset"]
                rev[so : so + 4] = b"\x00\x00\x00\x00"
                # +8-byte shift control must fail against target bytes
                shifted = struct.pack("<i", (slot["destination_va"] + 8) - (s + so + 4))
                self.assertNotEqual(shifted, tbytes[so : so + 4], f"+8 shift unexpectedly matched in {rec['id']}")
            self.assertEqual(bp.digest(bytes(rev)), rec["prior_source_body_sha256"], rec["id"])

            # 1-bit corruption control on first placed field must fail byte_progress.compare
            corrupt = bytearray(pbytes)
            corrupt[rec["placed_relocations"][0]["offset"]] ^= 0x01
            self.assertFalse(
                bp.compare(bytes(corrupt), tbytes, rec["relocations"])["relocation_qualified"],
                f"1-bit corruption did not fail for {rec['id']}",
            )

    def test_registry_or_staged_delta_passes_byte_progress(self) -> None:
        comps = json.loads((ROOT / "research/components.json").read_text(encoding="utf-8"))["components"]
        reg = _load_sharded_registry(ROOT)
        already_integrated = any(
            w.get("evidence") == f"{self.mod.PACKET_REL}/comparison.json" for w in reg["windows"]
        )
        if already_integrated:
            cov = bp.load_coverage(ROOT, "research/byte-windows.json", comps)
            risk_cov = cov["components"]["risk"]
            self.assertGreaterEqual(risk_cov["raw_equal_windows"], 254)
            return

        # Pre-sync staged validation: apply delta in a temporary registry file inside work/i3916
        _placed, _rejected, rebuilt, delta = self.mod.run_placement(ROOT, ROOT / "research/byte-windows.json")
        self.assertEqual(rebuilt, self.comp)
        manifest = verify_packets.parse_manifest(PACKET / "MANIFEST.sha256")
        pinned = next(digest for digest, path in manifest if path == "comparison.json")
        staged = json.loads(json.dumps(reg))
        staged["evidence_sha256"].update(delta["evidence_sha256"])
        staged["evidence_sha256"][f"{self.mod.PACKET_REL}/comparison.json"] = pinned
        by_id = {w["id"]: w for w in delta["windows"]}
        replaced = 0
        for i, w in enumerate(staged["windows"]):
            if w["id"] in by_id:
                staged["windows"][i] = by_id[w["id"]]
                replaced += 1
        self.assertEqual(replaced, 402)

        stage_dir = ROOT / "work/i3916"
        stage_dir.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".json", dir=stage_dir, delete=True, encoding="utf-8"
        ) as tf:
            json.dump(staged, tf)
            tf.flush()
            rel_stage = str(Path(tf.name).relative_to(ROOT))
            cov = bp.load_coverage(ROOT, rel_stage, comps)
            risk_cov = cov["components"]["risk"]
            self.assertGreaterEqual(risk_cov["windows"], 510)
            self.assertGreaterEqual(risk_cov["raw_equal_windows"], 254)
            self.assertEqual(risk_cov["relocation_qualified_windows"], risk_cov["windows"])


if __name__ == "__main__":
    unittest.main()
