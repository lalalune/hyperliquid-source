"""Verification and negative controls for RE-012-i3911-transport-bound-relocations (Issue #3911)."""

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
PACKET = ROOT / "research/work-items/RE-012-i3911-transport-bound-relocations"

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress as bp  # noqa: E402
from elf_index import sections  # noqa: E402


def _load_rebuild():
    spec = importlib.util.spec_from_file_location(
        "transport_i3911_bound_relocations_rebuild", PACKET / "rebuild.py"
    )
    mod = importlib.util.module_from_spec(spec)
    assert spec is not None and spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


class TransportI3911BoundRelocationsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = _load_rebuild()
        cls.comp = json.loads((PACKET / "comparison.json").read_text(encoding="utf-8"))
        cls.placed = (PACKET / "placed.bin").read_bytes()
        cls.target = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        cls.text = next(s for s in sections(cls.target) if s["name"] == ".text")

    def test_manifest_sha256_integrity(self) -> None:
        manifest = PACKET / "MANIFEST.sha256"
        lines = [
            ln.strip()
            for ln in manifest.read_text(encoding="utf-8").splitlines()
            if ln.strip()
        ]
        self.assertGreaterEqual(len(lines), 4)
        for line in lines:
            want, rel = line.split("  ", 1)
            actual = hashlib.sha256((PACKET / rel).read_bytes()).hexdigest()
            self.assertEqual(actual, want, f"MANIFEST mismatch for {rel}")

    def test_deterministic_rebuild_and_counts(self) -> None:
        reg = json.loads((ROOT / "research/byte-windows.json").read_text(encoding="utf-8"))
        already_integrated = any(
            w.get("evidence") == f"{self.mod.PACKET_REL}/comparison.json"
            for w in reg["windows"]
        )
        s = self.comp["summary"]
        self.assertEqual(s["source_packets"], 13)
        self.assertEqual(s["upgraded_windows"], 61)
        self.assertEqual(s["upgraded_bytes"], 16358)
        self.assertEqual(s["full_raw_equal_windows"], 61)
        self.assertEqual(s["full_raw_equal_bytes"], 16358)
        self.assertEqual(s["placed_relocations"], 386)
        self.assertEqual(s["surviving_relocations"], 0)
        self.assertEqual(s["mismatches"], 0)
        self.assertEqual(s["raw_equal_gain_bytes"], 1396)
        if not already_integrated:
            placed, comp, comp_bytes, _delta = self.mod.run_placement(
                ROOT, ROOT / "research/byte-windows.json"
            )
            self.assertEqual(placed, self.placed)
            self.assertEqual(comp_bytes, (PACKET / "comparison.json").read_bytes())
            self.assertEqual(comp["summary"], self.comp["summary"])
            self.assertEqual(comp["records"], self.comp["records"])

    def test_exact_match_reversibility_and_negative_controls(self) -> None:
        for rec in self.comp["records"]:
            s, e = rec["start"], rec["end"]
            n = e - s
            off0 = rec["source_offset"]
            pbytes = self.placed[off0 : off0 + n]
            self.assertEqual(bp.digest(pbytes), rec["source_body_sha256"])

            t_off = self.text["offset"] + (s - self.text["address"])
            tbytes = self.target[t_off : t_off + n]
            self.assertIsNone(rec["relocations"])
            self.assertEqual(pbytes, tbytes, rec["id"])

            res = bp.compare(pbytes, tbytes, [])
            self.assertTrue(res["raw_equal"], rec["id"])
            self.assertTrue(res["relocation_qualified"], rec["id"])

            # Control 1: +4-byte shifted target window must fail exact match.
            shifted_win = self.target[t_off + 4 : t_off + 4 + n]
            self.assertNotEqual(pbytes, shifted_win, f"+4 window shift matched {rec['id']}")

            # Control 2 & 3: Reversibility + +8-byte relocation shift control on every slot.
            rev = bytearray(pbytes)
            for slot in rec["placed_relocations"]:
                so = slot["offset"]
                rev[so : so + 4] = b"\x00\x00\x00\x00"
                kind = slot["binding_kind"]
                val = slot["bound_value"] + 8
                if kind == "tpoff":
                    bad_disp = val
                elif kind == "operand":
                    bad_disp = val - (s + so + 4)
                else:
                    bad_disp = val + slot["addend"] - (s + so)
                self.assertNotEqual(
                    struct.pack("<i", bad_disp),
                    tbytes[so : so + 4],
                    f"+8 relocation shift matched in {rec['id']}@{so}",
                )
            self.assertEqual(
                bp.digest(bytes(rev)), rec["prior_source_body_sha256"], rec["id"]
            )

            # Control 4: 1-bit flip on first placed displacement breaks raw equality.
            corrupt = bytearray(pbytes)
            corrupt[rec["placed_relocations"][0]["offset"]] ^= 0x01
            self.assertFalse(
                bp.compare(bytes(corrupt), tbytes, [])["raw_equal"],
                f"1-bit corruption did not fail for {rec['id']}",
            )

    def test_registry_or_staged_delta_passes_byte_progress(self) -> None:
        comps = json.loads(
            (ROOT / "research/components.json").read_text(encoding="utf-8")
        )["components"]
        reg = json.loads(
            (ROOT / "research/byte-windows.json").read_text(encoding="utf-8")
        )
        already_integrated = any(
            w.get("evidence") == f"{self.mod.PACKET_REL}/comparison.json"
            for w in reg["windows"]
        )
        if already_integrated:
            cov = bp.load_coverage(ROOT, "research/byte-windows.json", comps)
            by_id_cov = {r["id"]: r for r in cov["windows"]}
            for wid in self.mod.WINDOW_IDS:
                self.assertTrue(by_id_cov[wid]["raw_equal"], wid)
            return

        before = bp.load_coverage(ROOT, "research/byte-windows.json", comps)
        _placed, _comp, _comp_bytes, delta = self.mod.run_placement(
            ROOT, ROOT / "research/byte-windows.json"
        )
        staged = json.loads(json.dumps(reg))
        staged.setdefault("evidence_sha256", {}).update(delta["evidence_sha256"])
        by_id = {w["id"]: w for w in delta["windows"]}
        replaced = 0
        for i, w in enumerate(staged["windows"]):
            if w["id"] in by_id:
                staged["windows"][i] = by_id[w["id"]]
                replaced += 1
        self.assertEqual(replaced, 61)

        stage_dir = ROOT / "work/i3911"
        stage_dir.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".json", dir=stage_dir, delete=True, encoding="utf-8"
        ) as tf:
            json.dump(staged, tf)
            tf.flush()
            rel_stage = str(Path(tf.name).relative_to(ROOT))
            after = bp.load_coverage(ROOT, rel_stage, comps)

        self.assertEqual(
            after["totals"]["node115"]["raw_equal_windows"]
            - before["totals"]["node115"]["raw_equal_windows"],
            61,
        )
        self.assertEqual(
            after["totals"]["node115"]["raw_equal_bytes"]
            - before["totals"]["node115"]["raw_equal_bytes"],
            1396,
        )


if __name__ == "__main__":
    unittest.main()
