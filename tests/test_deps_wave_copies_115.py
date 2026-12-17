"""RE-002 #3929. Compiler-only inputs, disjoint witnesses and held-out comparisons."""
import json
from pathlib import Path
import runpy
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-node115-deps-wave-copies"
m = runpy.run_path(str(PACKET / "replay.py"))


class DependencyCopies(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.selection = json.loads((PACKET / "selection.json").read_bytes())
        cls.image = m["image"]()

    def test_replay(self):
        code, result = m["replay"](self.selection, *self.image)
        self.assertEqual((PACKET / "placed.bin").read_bytes(), code)
        self.assertEqual((PACKET / "comparison.json").read_bytes(), m["encode"](result))
        self.assertEqual((len(result["records"]), len(code)), (1221, 542698))
        self.assertEqual(len(result["excluded"]), 13)
        self.assertTrue(all(not r["accepted"] for r in result["excluded"]))
        self.assertEqual(sum(not r["relocations"] for r in result["records"]), 89)

    def test_pins_match_tree(self):
        # Hosted CI checks out one commit, where the history fallback finds no
        # older blob: a commit that rewrites an input re-pins selection.json.
        stale = [p for p, sha in sorted(self.selection["pins"].items())
                 if m["digest"]((ROOT / p).read_bytes()) != sha]
        self.assertEqual(stale, [], "stale selection pins: re-pin after checking the records read")

    def test_regenerated_inputs_read_from_history(self):
        # b2809dc3d rewrote these admission records; group 0x26ce820 reads record 6.
        path = "research/work-items/RE-009-node115-archive-admission/records.json"
        old = "fd536b43f44feec517757e25909108446cc920176376f9183183194ef0fbd560"
        self.assertNotEqual(m["digest"]((ROOT / path).read_bytes()), old)
        with self.assertRaisesRegex(ValueError, "archive-admission"):
            m["archive"](path, "0" * 64, "json")
        if not m["pinned_blob"](path, old):
            self.skipTest("pinned blob not in this (shallow) clone")
        record = m["archive"](path, old, "json")["records"][6]
        self.assertEqual((record["start"], record["source_offset"]), (0x26ce820, 3702))

    def test_disjoint_reads_and_bounds(self):
        frames, capture = self.image[2:]
        allowed = {w["start"] for w, _ in self.selection["groups"]}

        def read(a):
            self.assertIn(a, allowed)
            return capture(a)

        plans = m["plan"](self.selection, frames, read)
        self.assertFalse(plans.keys() & allowed)
        witness, raw, shape, preds = plans[0x17514e0]
        self.assertEqual((witness["start"], len(raw), len(shape)), (0x150e1d0, 14641, 271))
        altered = dict(self.selection, groups=[[witness, [witness["start"]]]])
        with self.assertRaisesRegex(ValueError, "overlap"):
            m["plan"](altered, frames, read)
        with self.assertRaisesRegex(ValueError, "target extent"):
            m["plan"](dict(self.selection, groups=[[witness, [0x1419300]]]), frames, read)

    def test_corruption(self):
        target = self.image[-1](0x17514e0)
        w, _ = next(pair for pair in self.selection["groups"] if pair[0]["start"] == 0x150e1d0)
        raw, shape = m["compiler"](w, self.selection["pins"])
        peer = self.image[-1](w["start"])
        preds = [m["destination"](peer, w["start"], f) for f in shape]
        with self.assertRaisesRegex(ValueError, "unmasked difference"):
            m["trial"](0x17514e0, raw, shape, preds, bytes([target[0] ^ 1])+target[1:])
        with self.assertRaisesRegex(ValueError, "extent"):
            m["trial"](0x17514e0, raw, shape, preds, target[:-1])
        _, baseline = m["trial"](0x17514e0, raw, shape, preds, target)
        offset = baseline["accepted"][0]
        i = next(i for i, f in enumerate(shape) if f[0] == offset)
        preds[i] += 8
        placed, shifted = m["trial"](0x17514e0, raw, shape, preds, target)
        self.assertNotIn(offset, shifted["accepted"])
        self.assertEqual(placed[offset:offset+4], bytes(4))
        self.assertEqual(len(shifted["relocations"]), len(baseline["relocations"])+1)
