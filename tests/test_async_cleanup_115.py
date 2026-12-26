"""Validate the archived four-state cancellation witness without invoking rustc."""
from copy import deepcopy
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import unittest

PACKET = Path("research/work-items/RE-012-i3927-async-cleanup")
spec = spec_from_file_location("async_cleanup", PACKET / "replay.py")
r = module_from_spec(spec)
spec.loader.exec_module(r)


class AsyncCleanup(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = r.load_target()
        cls.doc = json.loads((PACKET / "records.json").read_bytes())
        item, = cls.doc["records"]
        frame = deepcopy(item["frame"])
        for key in ("cie", "cfa", "lsda"):
            frame[key] = bytes.fromhex(frame[key])
        frame["sites"] = list(map(tuple, frame["sites"]))
        frame["types"] = tuple(frame["types"])
        frame["filters"] = {int(k): tuple(v) for k, v in frame["filters"].items()}
        cls.compiled = (item["symbol"], bytes.fromhex(item["raw"]), item["fields"],
                        frame, item["case_offsets"])

    def test_archived_build(self):
        r.context(self.image)
        self.assertEqual(self.doc["target_sha256"], r.SHA256)
        self.assertEqual(self.doc["commands"], [r.DEP, r.MAIN])
        for source in ("delay.rs", "scheduler.rs"):
            self.assertEqual(self.doc["sources"][source], r.digest((PACKET / source).read_bytes()))
        name, raw, fields, _, _ = self.compiled
        self.assertEqual(self.doc["bindings"], r.bindings(name, fields))
        self.assertEqual({int(k): v for k, v in self.doc["slots"].items()}, r.GOT)
        item, = self.doc["records"]
        self.assertEqual((item["start"], item["end"]), (0x2ca4090, 0x2ca427d))
        self.assertEqual((item["raw_equal"], item["fixed"]), (421, 417))
        self.assertEqual(item["raw_sha256"], r.digest(raw))
        linked = r.inspect(self.image, self.compiled)
        self.assertEqual(item["placed_sha256"], r.digest(linked))
        self.assertEqual((PACKET / "placed.bin").read_bytes(), linked)

    def test_fourth_guard(self):
        _, raw, fields, _, _ = self.compiled
        altered = bytes.fromhex(self.doc["control_raw"])
        self.assertEqual((raw[125], altered[125]), (3, 2))
        stats = r.compare(altered, self.image.body(r.RECORD, 493), fields)
        self.assertEqual(list(stats["non_relocation_difference_offsets"]), [125])
        self.assertEqual(self.doc["control_fixed_diff"], [125])

    def test_swapped_bindings(self):
        _, raw, fields, _, _ = self.compiled
        symbols = self.doc["bindings"]
        for pair in ((0x64dfdc8, 0x64dfdb8), (0x2c92940, 0x2c91ef0)):
            swapped = {s: pair[1-pair.index(v)] if v in pair else v for s, v in symbols.items()}
            with self.subTest(pair=pair):
                self.assertNotEqual(r.place(raw, fields, swapped), self.image.body(r.RECORD, 493))

    def test_table(self):
        for i in range(4):
            bad = deepcopy(self.compiled)
            bad[4][i] += 1
            with self.subTest(i=i), self.assertRaisesRegex(ValueError, "switch"):
                r.inspect(self.image, bad)

    def test_field_templates(self):
        _, raw, fields, _, _ = self.compiled
        for i, field in enumerate(fields):
            bad = bytearray(raw)
            bad[field["offset"]] = 1
            with self.subTest(i=i), self.assertRaisesRegex(ValueError, "field template"):
                r.place(bad, fields, self.doc["bindings"])
            for key, value in (("kind", 0), ("addend", 0), ("width", 1)):
                changed = deepcopy(fields)
                changed[i][key] = value
                with self.subTest(i=i, key=key), self.assertRaisesRegex(ValueError, "RELA type"):
                    r.place(raw, changed, self.doc["bindings"])

    def test_unwind(self):
        for key in ("cie", "cfa", "lsda", "sites", "filters"):
            bad = deepcopy(self.compiled)
            bad[3][key] = None
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, key.upper() if key == "cfa" else key):
                r.inspect(self.image, bad)


if __name__ == "__main__":
    unittest.main()
