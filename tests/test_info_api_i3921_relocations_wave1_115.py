"""Regression tests for RE-011-i3921-info-api-relocations-wave1-115 (Node #115)."""

from __future__ import annotations

import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PKT = ROOT / "research" / "work-items" / "RE-011-i3921-info-api-relocations-wave1-115"


def _load_rebuild():
    spec = importlib.util.spec_from_file_location("rebuild_i3921_reloc_w1", PKT / "rebuild.py")
    if spec is None or spec.loader is None:
        raise RuntimeError("failed to load rebuild.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class InfoApiRelocationsWave1Test(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = _load_rebuild()

    def test_pinned_check_and_negative_controls(self) -> None:
        res = self.mod.verify_all()
        s = res["summary"]
        self.assertEqual(s["windows_total"], 126)
        self.assertEqual(s["relocations_placed"], 577)
        self.assertGreaterEqual(s["raw_equal_gain_bytes"], 2130)
        self.assertEqual(s["newly_raw_equal_windows"], 2)
        neg = res["negative_controls"]
        self.assertTrue(neg["wrong_digest_rejected"])
        self.assertEqual(neg["shift_4b_failed"], 126)
        self.assertEqual(neg["bitflip_1b_failed"], 126)
        self.assertEqual(neg["reloc_shift_8b_failed"], 577)

    def test_post_promotion_inline_and_indirect_prior_candidate(self) -> None:
        comp = json.loads((PKT / "comparison.json").read_text(encoding="utf-8"))
        rec_by_id = {r["id"]: (idx, r) for idx, r in enumerate(comp["records"])}

        with tempfile.TemporaryDirectory(prefix="hl115_i3921_reloc_w1_") as td:
            td_path = Path(td)
            reg = self.mod.byte_progress.load_registry(ROOT)
            ev_cache = {}
            new_wins = []
            for i, w in enumerate(reg["windows"]):
                if w["id"] in rec_by_id:
                    ridx, rec = rec_by_id[w["id"]]
                    orig = self.mod.unwrap_original(w, ev_cache)
                    promoted = dict(w)
                    promoted["source"] = {
                        "path": "research/work-items/RE-011-i3921-info-api-relocations-wave1-115/placed.bin",
                        "encoding": "binary",
                        "offset": rec["source_offset"],
                        "body_sha256": rec["source_body_sha256"],
                    }
                    promoted["relocations"] = {
                        "path": "research/work-items/RE-011-i3921-info-api-relocations-wave1-115/comparison.json",
                        "pointer": ["records", ridx, "relocations"],
                    }
                    # Test both inline and indirect prior_candidate unwrapping
                    if i % 2 == 0:
                        promoted["prior_candidate"] = {
                            "source": orig["source"],
                            "relocations": orig["relocations"],
                        }
                    else:
                        prev_idx = next(
                            j for j, e in enumerate(json.loads((PKT / "previous.json").read_text(encoding='utf-8'))["entries"])
                            if e["id"] == w["id"]
                        )
                        promoted["prior_candidate"] = {
                            "path": "research/work-items/RE-011-i3921-info-api-relocations-wave1-115/previous.json",
                            "pointer": ["entries", prev_idx],
                        }
                    new_wins.append(promoted)
                else:
                    new_wins.append(w)

            prior_after, fnd_after = self.mod.discover_prior_entries(
                windows_override=new_wins, allowed_ids=set(rec_by_id.keys())
            )
            pinned_prev = json.loads((PKT / "previous.json").read_text(encoding="utf-8"))
            self.assertEqual(prior_after, pinned_prev["entries"])
            bin_data, secs = self.mod.load_binary()
            elf = self.mod.ElfSymbolTables(bin_data, secs)
            comp_after, placed_after = self.mod.run_placement(prior_after, fnd_after, bin_data, secs, elf)
            self.assertEqual(comp_after, comp)
            self.assertEqual(placed_after, (PKT / "placed.bin").read_bytes())


if __name__ == "__main__":
    unittest.main()
