"""Regression tests for RE-012-i3911-transport-fp-relocations-wave4 on Node #115."""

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
if str(ROOT / "tools") not in sys.path:
    sys.path.insert(0, str(ROOT / "tools"))

import byte_progress as bp
from elf_index import sections
sys.path.insert(0, str(ROOT / "tests"))
from replaced_rows import ReplacedRows  # noqa: E402


def _held(reg, packet_rel, ids):
    """The rows of these windows that cite the packet, also where a later packet kept them as prior_candidate."""
    chain = ReplacedRows(ROOT, reg)
    ours = lambda w: w.get("evidence") == f"{packet_rel}/comparison.json"
    return [chain.pinned(w, ours) for w in reg["windows"] if w["id"] in ids and any(map(ours, chain.chain(w, ())))]

PACKET = ROOT / "research/work-items/RE-012-i3911-transport-fp-relocations-wave4"


def _load_rebuild():
    spec = importlib.util.spec_from_file_location("transport_wave4_rebuild", PACKET / "rebuild.py")
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TransportI3911FpRelocationsWave4Test(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = _load_rebuild()
        cls.comp = json.loads((PACKET / "comparison.json").read_text(encoding="utf-8"))
        cls.placed = (PACKET / "placed.bin").read_bytes()
        cls.target = (ROOT / cls.mod.TARGET_REL).read_bytes()
        cls.text = next(s for s in sections(cls.target) if s["name"] == ".text")

    def test_manifest_sha256_integrity(self) -> None:
        manifest = PACKET / "MANIFEST.sha256"
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-i3911-transport-fp-relocations-wave4/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'comparison.json', 'placed.bin', 'rebuild.py'])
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
        reg = bp.load_registry(ROOT, "research/byte-windows.json")
        already_integrated = bool(_held(reg, self.mod.PACKET_REL, {r["id"] for r in self.comp["records"]}))
        s = self.comp["summary"]
        self.assertEqual(s["upgraded_windows"], 14)
        self.assertEqual(s["upgraded_bytes"], 2718)
        self.assertEqual(s["full_raw_equal_windows"], 7)
        self.assertEqual(s["full_raw_equal_bytes"], 799)
        self.assertEqual(s["placed_relocations"], 61)
        self.assertEqual(s["surviving_relocations"], 18)
        self.assertEqual(s["rejected_relocations"], 0)
        self.assertEqual(s["mismatches"], 0)
        self.assertGreater(s["raw_equal_gain_bytes"], 200)

        if not already_integrated:
            placed, comp, comp_bytes, _delta = self.mod.run_placement(
                ROOT, ROOT / "research/byte-windows.json"
            )
            self.assertEqual(placed, self.placed)
            self.assertEqual(comp_bytes, (PACKET / "comparison.json").read_bytes())
            self.assertEqual(comp["summary"], self.comp["summary"])
            self.assertEqual(comp["records"], self.comp["records"])

    def test_reversibility_shift_and_corruption_controls(self) -> None:
        for rec in self.comp["records"]:
            s, e = rec["start"], rec["end"]
            n = e - s
            pbytes = self.placed[rec["source_offset"] : rec["source_offset"] + n]
            self.assertEqual(bp.digest(pbytes), rec["source_body_sha256"])

            t_off = self.text["offset"] + (s - self.text["address"])
            tbytes = self.target[t_off : t_off + n]
            rels = rec["relocations"] or []

            res = bp.compare(pbytes, tbytes, rels)
            self.assertTrue(res["relocation_qualified"], rec["id"])
            if not rels:
                self.assertTrue(res["raw_equal"], rec["id"])
                self.assertEqual(pbytes, tbytes, rec["id"])

            # Control 1: +4-byte shifted target window fails qualification.
            shifted_win = self.target[t_off + 4 : t_off + 4 + n]
            self.assertFalse(
                bp.compare(pbytes, shifted_win, rels)["relocation_qualified"],
                f"+4 window shift matched {rec['id']}",
            )

            # Control 2 & 3: Exact reversal (including opcode rewrites) + +8-byte shift on every slot.
            rev = bytearray(pbytes)
            for slot in rec["placed_relocations"]:
                so = slot["offset"]
                rev[so : so + 4] = bytes.fromhex(slot["prior_field_hex"])
                for rw in slot["opcode_rewrites"]:
                    before = bytes.fromhex(rw["before_hex"])
                    rev[rw["offset"] : rw["offset"] + len(before)] = before

                bad_val = slot["destination_va"] + 8
                bad_disp = bad_val if slot["is_tpoff"] else (bad_val + slot["addend"] - (s + so))
                self.assertNotEqual(
                    struct.pack("<i", bad_disp),
                    tbytes[so : so + 4],
                    f"+8 relocation shift matched in {rec['id']}@{so}",
                )
            self.assertEqual(
                bp.digest(bytes(rev)), rec["prior_source_body_sha256"], rec["id"]
            )

            # Control 4: 1-bit flip on first placed displacement breaks qualification.
            corrupt = bytearray(pbytes)
            corrupt[rec["placed_relocations"][0]["offset"]] ^= 0x01
            self.assertFalse(
                bp.compare(bytes(corrupt), tbytes, rels)["relocation_qualified"],
                f"1-bit corruption did not fail for {rec['id']}",
            )

    def test_registry_or_staged_delta_passes_byte_progress(self) -> None:
        reg = bp.load_registry(ROOT, "research/byte-windows.json")
        already_integrated = bool(_held(reg, self.mod.PACKET_REL, {r["id"] for r in self.comp["records"]}))
        if already_integrated:
            comps = json.loads(
                (ROOT / "research/components.json").read_text(encoding="utf-8")
            )["components"]
            # wave2 proves seven of these bodies too, so a row may cite either
            # packet. Check all 14 windows against what this packet placed.
            records = {r["id"]: r for r in self.comp["records"]}
            wins = [w for w in reg["windows"] if w["id"] in records]
            self.assertEqual(len(wins), len(records))
            mini = self.mod._mini_registry(ROOT, reg, wins)
            stage_dir = ROOT / "work/i3911"
            stage_dir.mkdir(parents=True, exist_ok=True)
            with tempfile.NamedTemporaryFile(
                mode="w", suffix=".json", dir=stage_dir, delete=True, encoding="utf-8"
            ) as tf:
                json.dump(mini, tf)
                tf.flush()
                cov = bp.load_coverage(ROOT, str(Path(tf.name).relative_to(ROOT)), comps)
            for row in cov["windows"]:
                rec = records[row["id"]]
                n = rec["end"] - rec["start"]
                body = self.placed[rec["source_offset"] : rec["source_offset"] + n]
                off = self.text["offset"] + rec["start"] - self.text["address"]
                proved = bp.compare(
                    body, self.target[off : off + n], rec["relocations"] or []
                )
                self.assertTrue(row["relocation_qualified"], row["id"])
                self.assertGreaterEqual(
                    row["raw_equal_bytes"], proved["raw_equal_bytes"], row["id"]
                )
            self.assertGreaterEqual(
                cov["components"]["transport"]["raw_equal_windows"], 7
            )
            return

        _placed, comp, _comp_bytes, delta = self.mod.run_placement(
            ROOT, ROOT / "research/byte-windows.json"
        )
        res = self.mod.stage_check(ROOT, delta)
        self.assertEqual(res["replaced_windows"], 14)
        self.assertEqual(res["fp_raw_equal_window_gain"], 7)
        self.assertEqual(res["fp_raw_equal_byte_gain"], comp["summary"]["raw_equal_gain_bytes"])


if __name__ == "__main__":
    unittest.main()
