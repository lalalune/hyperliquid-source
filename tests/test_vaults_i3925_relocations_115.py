"""Verification and negative controls for RE-001-i3925-vaults-relocations (Issue #3925)."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import struct
import sys
import tempfile
import unittest
from pathlib import Path

import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import vaults_registry_i3925 as vreg  # noqa: E402
ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-i3925-vaults-relocations"
DELTA = ROOT / "work/i3925/delta-batch1-vaults-relocations.json"

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress as bp  # noqa: E402
from elf_index import sections  # noqa: E402


def _load_rebuild():
    spec = importlib.util.spec_from_file_location("vaults_i3925_reloc_rebuild", PACKET / "rebuild.py")
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


class VaultsI3925RelocationsTest(unittest.TestCase):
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
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-i3925-vaults-relocations/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'comparison.json', 'offline.log', 'placed.bin', 'rebuild.py', 'rejected.bin'])
        lines = [ln.strip() for ln in manifest.read_text(encoding="utf-8").splitlines() if ln.strip()]
        self.assertGreaterEqual(len(lines), 6)
        for line in lines:
            want, rel = line.split("  ", 1)
            actual = hashlib.sha256((PACKET / rel).read_bytes()).hexdigest()
            self.assertEqual(actual, want, f"MANIFEST mismatch for {rel}")

    def test_deterministic_rebuild_and_counts(self) -> None:
        placed, rejected, comp, _delta = self.mod.run_placement(ROOT, ROOT / "research/byte-windows.json")
        self.assertEqual(placed, self.placed)
        self.assertEqual(rejected, self.rejected)
        self.assertEqual(comp["summary"], self.comp["summary"])
        self.assertEqual(comp["records"], self.comp["records"])
        s = self.comp["summary"]
        self.assertEqual(s["upgraded_windows"], 113)
        self.assertEqual(s["full_raw_equal_windows"], 109)
        self.assertEqual(s["full_raw_equal_bytes"], 20677)
        self.assertEqual(s["accepted_relocations"], 357)
        self.assertEqual(s["rejected_relocations"], 0)
        self.assertEqual(s["raw_equal_byte_gain"], 1413)

    def test_original_census_order_and_input_controls(self) -> None:
        rows = self.mod.wave1_windows(vreg.load()["windows"])
        self.assertEqual(len(rows), 129)
        self.assertEqual(sum(w["end"] - w["start"] for w in rows), 27806)
        self.assertEqual([w["id"] for w in rows[:113]], [r["id"] for r in self.comp["records"]])
        self.assertEqual(self.mod.wave1_windows(rows[::-1]), rows)
        bad_source = {**rows[0]["source"], "body_sha256": "0" * 64}
        for name, altered in (
            ("missing unplaced row", rows[:-1]),
            ("duplicate", rows + rows[:1]),
            ("unlinked body", [{**rows[0], "source": bad_source}, *rows[1:]]),
            ("census pointer", [{**rows[0], "relocations": rows[1]["relocations"]}, *rows[1:]]),
        ):
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "vaults census"):
                self.mod.wave1_windows(altered)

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

            # Verify placed body under surviving relocations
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
        reg = vreg.load()
        already_integrated = any(
            w.get("evidence") == f"{self.mod.PACKET_REL}/comparison.json" for w in reg["windows"]
        )
        if already_integrated:
            cov = bp.load_coverage(ROOT, "research/byte-windows.json", comps)
            vault_cov = cov["components"]["vaults"]
            self.assertGreaterEqual(vault_cov["raw_equal_windows"], 109)
            return

        # Pre-sync staged validation: apply delta in a temporary registry file inside work/i3925
        _placed, _rejected, _comp, delta = self.mod.run_placement(ROOT, ROOT / "research/byte-windows.json")
        staged = json.loads(json.dumps(reg))
        staged["evidence_sha256"].update(delta["evidence_sha256"])
        by_id = {w["id"]: w for w in delta["windows"]}
        replaced = 0
        for i, w in enumerate(staged["windows"]):
            if w["id"] in by_id:
                staged["windows"][i] = by_id[w["id"]]
                replaced += 1
        self.assertEqual(replaced, 113)

        stage_dir = ROOT / "work/i3925"
        stage_dir.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".json", dir=stage_dir, delete=True, encoding="utf-8"
        ) as tf:
            json.dump(staged, tf)
            tf.flush()
            rel_stage = str(Path(tf.name).relative_to(ROOT))
            cov = bp.load_coverage(ROOT, rel_stage, comps)
            vault_cov = cov["components"]["vaults"]
            self.assertGreaterEqual(vault_cov["windows"], 129)
            self.assertGreaterEqual(vault_cov["bytes"], 27806)
            self.assertGreaterEqual(vault_cov["raw_equal_windows"], 109)
            self.assertEqual(vault_cov["relocation_qualified_windows"], vault_cov["windows"])


if __name__ == "__main__":
    unittest.main()
