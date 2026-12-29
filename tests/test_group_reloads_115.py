"""RE-010 #3924, incomplete outer liquidation selector comparisons."""
from pathlib import Path
import copy
import importlib.util
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-010-i3924-group-reloads"
spec = importlib.util.spec_from_file_location("group_reload_comparison", HERE / "verify.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)


@unittest.skipUnless((ROOT / "artifacts/node/115/hl-node").exists(), "node #115 required")
class Comparison(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = v.uc.load_target()
        cls.blob, cls.doc, cls.objects = v.stored()

    def test_replay(self):
        self.assertEqual(v.report(self.objects, self.image), (self.blob, self.doc))
        self.assertEqual([r["placed_equal"] for r in self.doc["records"]], [1825, 1823, 1825, 1823])
        first, second = [self.objects[i][2][0] for i in (0, 2)]
        self.assertEqual([i for i, (a, b) in enumerate(zip(first, second)) if a != b], [84, 85, 387, 388])

    def test_registry_compares_original_objects(self):
        registry = ROOT / "research/byte-windows/ported-codex-branches-115.json"
        import json
        windows = json.loads(registry.read_bytes())["windows"]
        for index in (0, 2):
            record = self.doc["records"][index]
            w, = [w for w in windows if w["start"] == record["start"]]
            self.assertEqual(w["end"], record["end"])
            # Superseded in-place by RE-010-i3924-group-reloads-match (0 fixed diffs);
            # prior_candidate preserves this original 4-diff comparison record verbatim.
            prior = w["prior_candidate"]
            self.assertEqual(prior["end"], record["end"])
            self.assertEqual(prior["source"]["offset"], record["offset"])
            self.assertEqual(prior["source"]["body_sha256"], record["source_sha256"])
            self.assertEqual(prior["relocations"]["pointer"], ["records", index, "relocations"])
            mask = {field["offset"] + i for field in record["relocations"] for i in range(4)}
            self.assertEqual(len(mask), 64)
            self.assertTrue(mask.isdisjoint(v.DIFFERENCES))
            self.assertEqual(record["differing_offsets"], v.DIFFERENCES)

    def test_crossed_layout(self):
        with self.assertRaisesRegex(ValueError, "difference offsets"):
            v.compare("recording", *self.objects[0][2], self.image)

    def test_unchanged_mismatch(self):
        for layout, control, (raw, fields, frame) in self.objects:
            for pos in [0, *v.DIFFERENCES, v.SIZE - 7]:
                altered = bytearray(raw)
                altered[pos] ^= 1
                with self.assertRaises(ValueError):
                    v.compare(layout, altered, fields, frame, self.image, control)

    def test_no_extra_fields(self):
        for layout, control, (raw, fields, frame) in self.objects:
            for i, field in enumerate(fields):
                with self.assertRaisesRegex(ValueError, "field list"):
                    v.compare(layout, raw, fields[:i]+fields[i+1:], frame, self.image, control)
                altered = bytearray(raw)
                altered[field[0]] = 1
                with self.assertRaisesRegex(ValueError, "placeholder"):
                    v.compare(layout, altered, fields, frame, self.image, control)

    def test_frame(self):
        layout, control, (raw, fields, frame) = self.objects[0]
        wrong = copy.deepcopy(frame)
        wrong["sites"][0][0] += 1
        with self.assertRaisesRegex(ValueError, "unwind"):
            v.compare(layout, raw, fields, wrong, self.image, control)

    def test_source_control(self):
        for layout, control, obj in self.objects:
            with self.assertRaisesRegex(ValueError, "difference offsets"):
                v.compare(layout, *obj, self.image, not control)


if __name__ == "__main__":
    unittest.main()
