"""Regression tests for RE-011-i3918-evm-send-to-evm-serializers-wave2-115 (Node #115)."""

from __future__ import annotations

import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PKT = ROOT / "research" / "work-items" / "RE-011-i3918-evm-send-to-evm-serializers-wave2-115"


def _load_verify():
    spec = importlib.util.spec_from_file_location("verify_b20a_115", PKT / "verify.py")
    if spec is None or spec.loader is None:
        raise RuntimeError("failed to load verify.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class EvmSendToEvmSerializersWave2Test(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.mod = _load_verify()
        cls.ctx = cls.mod.load_node115_context()

    def test_pinned_verification_and_negative_controls(self) -> None:
        res = self.mod.verify_pinned(self.ctx)
        s = res["summary"]
        self.assertEqual(s["windows_total"], 4)
        self.assertEqual(s["bytes_total"], 1335)
        self.assertEqual(s["non_reloc_diffs"], 0)
        self.assertEqual(s["relocations_total"], 31)
        self.assertEqual(s["relocations_placed"], 26)
        self.assertEqual(s["raw_equal_bytes"], 1317)
        neg = res["negative_controls"]
        self.assertTrue(neg["wrong_digest_rejected"])
        self.assertEqual(neg["shift_4b_failed"], 4)
        self.assertEqual(neg["bitflip_1b_failed"], 4)
        self.assertEqual(neg["reloc_shift_8b_failed"], 26)

    def test_post_promotion_exact_span_overlap_allowed_and_partial_rejected(self) -> None:
        comp = json.loads((PKT / "comparison.json").read_text(encoding="utf-8"))
        built_map = {}
        for w in comp["windows"]:
            built_map[w["builder_key"]] = {
                "symbol": w["symbol"],
                "size": w["size"],
                "unlinked_hex": w["unlinked_hex"],
                "relocations": [
                    {"offset": r["offset"], "r_type": r["r_type"], "addend": r["addend"]}
                    for r in w["relocations"]
                ],
            }

        # Simulated post-promotion state: exact spans registered under same IDs -> allowed.
        ctx_promoted = dict(self.ctx)
        ctx_promoted["covered_spans"] = list(self.ctx["covered_spans"]) + [
            (r["start"], r["end"], r["id"]) for r in comp["records"]
        ]
        recomp, _ = self.mod.evaluate(built_map, ctx_promoted)
        self.assertEqual(recomp["summary"]["bytes_total"], 1335)

        # Partial overlap even under same ID -> rejected.
        ctx_partial = dict(self.ctx)
        r0 = comp["records"][0]
        ctx_partial["covered_spans"] = list(self.ctx["covered_spans"]) + [
            (r0["start"] + 1, r0["end"], r0["id"])
        ]
        with self.assertRaises(RuntimeError):
            self.mod.evaluate(built_map, ctx_partial)

    def test_byte_progress_compare_matches_every_record(self) -> None:
        if str(ROOT / "tools") not in sys.path:
            sys.path.insert(0, str(ROOT / "tools"))
        comp = json.loads((PKT / "comparison.json").read_text(encoding="utf-8"))
        bodies = (PKT / "bodies.bin").read_bytes()
        self.mod.verify_byte_progress_compare(comp, bodies, self.ctx)


if __name__ == "__main__":
    unittest.main()
