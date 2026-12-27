"""Verification and negative controls for RE-012-i3911-transport-fp-relocations-wave3 (Issue #3911)."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import runpy
import struct
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-012-i3911-transport-fp-relocations-wave3"

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress as bp  # noqa: E402
from elf_index import sections  # noqa: E402
sys.path.insert(0, str(ROOT / "tests"))
from replaced_rows import ReplacedRows  # noqa: E402


def _held(reg, packet_rel, ids):
    """The rows of these windows that cite the packet, also where a later packet kept them as prior_candidate."""
    chain = ReplacedRows(ROOT, reg)
    ours = lambda w: w.get("evidence") == f"{packet_rel}/comparison.json"
    return [chain.pinned(w, ours) for w in reg["windows"] if w["id"] in ids and any(map(ours, chain.chain(w, ())))]


def _load_rebuild():
    spec = importlib.util.spec_from_file_location(
        "transport_i3911_fp_relocations_wave3_rebuild", PACKET / "rebuild.py"
    )
    mod = importlib.util.module_from_spec(spec)
    assert spec is not None and spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


class TransportI3911FpRelocationsWave3Test(unittest.TestCase):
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
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-i3911-transport-fp-relocations-wave3/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'comparison.json', 'placed.bin', 'rebuild.py', 'rejected.bin'])
        lines = [
            ln.strip()
            for ln in manifest.read_text(encoding="utf-8").splitlines()
            if ln.strip()
        ]
        self.assertGreaterEqual(len(lines), 5)
        for line in lines:
            want, rel = line.split("  ", 1)
            actual = hashlib.sha256((PACKET / rel).read_bytes()).hexdigest()
            self.assertEqual(actual, want, f"MANIFEST mismatch for {rel}")

    def test_deterministic_rebuild_and_counts(self) -> None:
        reg = bp.load_registry(ROOT, "research/byte-windows.json")
        already_integrated = bool(_held(reg, self.mod.PACKET_REL, {r["id"] for r in self.comp["records"]}))
        s = self.comp["summary"]
        self.assertEqual(s["eligible_windows"], 12)
        self.assertEqual(s["eligible_bytes"], 5041)
        self.assertEqual(s["upgraded_windows"], 10)
        self.assertEqual(s["upgraded_bytes"], 4745)
        self.assertEqual(s["untouched_windows"], 2)
        self.assertEqual(s["proposed_relocations"], 90)
        self.assertEqual(s["accepted_relocations"], 90)
        self.assertEqual(s["rejected_relocations"], 0)
        self.assertEqual(s["raw_equal_gain_bytes"], 337)
        if not already_integrated:
            placed, rejected, comp, comp_bytes, _delta = self.mod.run_placement(
                ROOT, ROOT / "research/byte-windows.json"
            )
            self.assertEqual(placed, self.placed)
            self.assertEqual(rejected, self.rejected)
            self.assertEqual(comp_bytes, (PACKET / "comparison.json").read_bytes())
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

            # Reversibility: zeroing placed 4-byte fields recovers exact prior compiler body.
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
        reg = bp.load_registry(ROOT, "research/byte-windows.json")
        already_integrated = bool(_held(reg, self.mod.PACKET_REL, {r["id"] for r in self.comp["records"]}))
        if already_integrated:
            comps = json.loads(
                (ROOT / "research/components.json").read_text(encoding="utf-8")
            )["components"]
            # Count under the owners the packet was built with: transport-lead moved the
            # ClientBlocksError windows to node-runtime (RE-001-node115-function-owners/moved-windows.tsv).
            sys.path.append(str(ROOT / "research/work-items/RE-001-node115-function-owners"))
            from moved import restore
            # RE-012-node115-transport-owner-corrections later moved the GossipPriorityGasAuction serializers to orderbook.
            corrections = runpy.run_path(
                str(ROOT / "research/work-items/RE-012-node115-transport-owner-corrections/corrections.py")
            )
            held = _held(reg, self.mod.PACKET_REL, {r["id"] for r in self.comp["records"]})
            wins = restore(corrections["restore"](held))
            mini = self.mod._mini_registry(ROOT, reg, wins)
            stage_dir = ROOT / "work/i3911"
            stage_dir.mkdir(parents=True, exist_ok=True)
            with tempfile.NamedTemporaryFile(
                mode="w", suffix=".json", dir=stage_dir, delete=True, encoding="utf-8"
            ) as tf:
                json.dump(mini, tf)
                tf.flush()
                cov = bp.load_coverage(ROOT, str(Path(tf.name).relative_to(ROOT)), comps)
            self.assertEqual(cov["components"]["transport"]["relocation_qualified_windows"], 10)
            return

        _placed, _rejected, _comp, _comp_bytes, delta = self.mod.run_placement(
            ROOT, ROOT / "research/byte-windows.json"
        )
        res = self.mod.stage_check(ROOT, delta)
        self.assertEqual(res["replaced_windows"], 10)
        self.assertEqual(res["raw_equal_gain_bytes"], 337)


if __name__ == "__main__":
    unittest.main()
