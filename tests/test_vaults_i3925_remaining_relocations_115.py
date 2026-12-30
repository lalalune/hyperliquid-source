"""Verification and negative controls for RE-001-i3925-vaults-remaining-relocations (Issue #3925)."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import struct
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-i3925-vaults-remaining-relocations"

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress as bp  # noqa: E402
from elf_index import sections  # noqa: E402


def _load_rebuild():
    spec = importlib.util.spec_from_file_location(
        "vaults_i3925_remaining_reloc_rebuild", PACKET / "rebuild.py"
    )
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


class VaultsI3925RemainingRelocationsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = _load_rebuild()
        cls.comp = json.loads((PACKET / "comparison.json").read_text(encoding="utf-8"))
        cls.placed = (PACKET / "placed.bin").read_bytes()
        cls.rejected = (PACKET / "rejected.bin").read_bytes()
        cls.target = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        cls.text = next(s for s in sections(cls.target) if s["name"] == ".text")

    def test_manifest_sha256_integrity(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-i3925-vaults-remaining-relocations/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'comparison.json', 'offline.log', 'placed.bin', 'rebuild.py', 'rejected.bin'])
        manifest = PACKET / "MANIFEST.sha256"
        lines = [
            ln.strip()
            for ln in manifest.read_text(encoding="utf-8").splitlines()
            if ln.strip()
        ]
        self.assertGreaterEqual(len(lines), 6)
        for line in lines:
            want, rel = line.split("  ", 1)
            actual = hashlib.sha256((PACKET / rel).read_bytes()).hexdigest()
            self.assertEqual(actual, want, f"MANIFEST mismatch for {rel}")

    def test_deterministic_rebuild_and_counts(self) -> None:
        reg = bp.load_registry(ROOT, "research/byte-windows.json")
        already_integrated = any(
            w.get("evidence") == f"{self.mod.PACKET_REL}/comparison.json"
            for w in reg["windows"]
        )
        s = self.comp["summary"]
        self.assertEqual(s["eligible_windows"], 20)
        self.assertEqual(s["upgraded_windows"], 16)
        self.assertEqual(s["upgraded_bytes"], 6092)
        self.assertEqual(s["full_raw_equal_windows"], 4)
        self.assertEqual(s["full_raw_equal_bytes"], 920)
        self.assertEqual(s["proposed_relocations"], 69)
        self.assertEqual(s["accepted_relocations"], 69)
        self.assertEqual(s["rejected_relocations"], 0)
        self.assertEqual(s["raw_equal_gain_bytes"], 253)
        if not already_integrated:
            placed, rejected, comp, _comp_bytes, _delta = self.mod.run_placement(
                ROOT, ROOT / "research/byte-windows.json"
            )
            self.assertEqual(placed, self.placed)
            self.assertEqual(rejected, self.rejected)
            self.assertEqual(comp["summary"], self.comp["summary"])
            self.assertEqual(comp["records"], self.comp["records"])

    def test_reversibility_shift_and_corruption_controls(self) -> None:
        for rec in self.comp["records"]:
            s, e = rec["start"], rec["end"]
            n = e - s
            off0 = rec["source_offset"]
            pbytes = self.placed[off0 : off0 + n]
            self.assertEqual(bp.digest(pbytes), rec["source_body_sha256"])

            t_off = self.text["offset"] + (s - self.text["address"])
            tbytes = self.target[t_off : t_off + n]
            rels = rec["relocations"] or []

            res = bp.compare(pbytes, tbytes, rels)
            self.assertTrue(res["relocation_qualified"], rec["id"])
            if rec["full_raw_equal"]:
                self.assertIsNone(rec["relocations"])
                self.assertTrue(res["raw_equal"], rec["id"])
                self.assertEqual(pbytes, tbytes, rec["id"])

            # Reversibility: zeroing placed 4-byte fields recovers prior compiler body.
            rev = bytearray(pbytes)
            for slot in rec["placed_relocations"]:
                so = slot["offset"]
                rev[so : so + 4] = b"\x00\x00\x00\x00"
                shifted = struct.pack("<i", (slot["destination_va"] + 8) - (s + so + 4))
                self.assertNotEqual(
                    shifted,
                    tbytes[so : so + 4],
                    f"+8 shift unexpectedly matched in {rec['id']}",
                )
            self.assertEqual(
                bp.digest(bytes(rev)), rec["prior_source_body_sha256"], rec["id"]
            )

            # 1-bit flip on first placed displacement must break qualification.
            corrupt = bytearray(pbytes)
            corrupt[rec["placed_relocations"][0]["offset"]] ^= 0x01
            self.assertFalse(
                bp.compare(bytes(corrupt), tbytes, rels)["relocation_qualified"],
                f"1-bit corruption did not fail for {rec['id']}",
            )

    def test_registry_or_staged_delta_passes_byte_progress(self) -> None:
        comps = json.loads(
            (ROOT / "research/components.json").read_text(encoding="utf-8")
        )["components"]
        reg = bp.load_registry(ROOT, "research/byte-windows.json")
        def collect_ev(win, out):
            if isinstance(win.get("evidence"), str):
                out.add(win["evidence"])
            src = win.get("source")
            if isinstance(src, dict) and isinstance(src.get("path"), str):
                out.add(src["path"])
            rel = win.get("relocations")
            if isinstance(rel, dict) and isinstance(rel.get("path"), str):
                out.add(rel["path"])
            if isinstance(win.get("prior_candidate"), dict):
                collect_ev(win["prior_candidate"], out)

        vault_wins = [w for w in reg["windows"] if w.get("component") == "vaults"]
        already_integrated = any(
            w.get("evidence") == f"{self.mod.PACKET_REL}/comparison.json"
            for w in vault_wins
        )
        merged_ev = dict(reg.get("evidence_sha256", {}))
        if not already_integrated:
            _placed, _rejected, _comp, _comp_bytes, delta = self.mod.run_placement(
                ROOT, ROOT / "research/byte-windows.json"
            )
            merged_ev.update(delta["evidence_sha256"])
            by_id = {w["id"]: w for w in delta["windows"]}
            replaced = 0
            new_vault_wins = []
            for w in vault_wins:
                if w["id"] in by_id:
                    new_vault_wins.append(by_id[w["id"]])
                    replaced += 1
                else:
                    new_vault_wins.append(w)
            self.assertEqual(replaced, 16)
            vault_wins = new_vault_wins

        ev_paths = set()
        for w in vault_wins:
            collect_ev(w, ev_paths)
        staged = {k: v for k, v in reg.items() if k not in ("shards", "windows", "evidence_sha256")}
        staged["evidence_sha256"] = {k: v for k, v in merged_ev.items() if k in ev_paths}
        staged["windows"] = vault_wins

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
            self.assertGreaterEqual(vault_cov["raw_equal_windows"], 113)
            self.assertGreaterEqual(vault_cov["raw_equal_bytes"], 27316)


if __name__ == "__main__":
    unittest.main()
