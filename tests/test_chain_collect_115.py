"""Validate the archived two-source collector witness without invoking rustc."""
from copy import deepcopy
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import unittest

PACKET = Path("research/work-items/RE-002-i11390-chain-collect")
spec = spec_from_file_location("chain_collect", PACKET / "replay.py")
r = module_from_spec(spec)
spec.loader.exec_module(r)


class ChainCollect(unittest.TestCase):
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
                        frame)

    def test_archived_build(self):
        r.context(self.image)
        self.assertEqual(self.doc["target_sha256"], r.SHA256)
        self.assertEqual(self.doc["commands"], r.COMMANDS)
        for source in ("gather.rs",):
            self.assertEqual(self.doc["sources"][source], r.digest((PACKET / source).read_bytes()))
        self.assertEqual(self.doc["sources"][str(r.SHIM)], r.digest(r.SHIM.read_bytes()))
        name, raw, fields, _ = self.compiled
        self.assertEqual(self.doc["bindings"], r.bindings(fields))
        self.assertEqual({int(k): v for k, v in self.doc["slots"].items()}, r.GOT)
        item, = self.doc["records"]
        self.assertEqual((item["start"], item["end"]), (0x236c710, 0x236ca25))
        self.assertEqual((item["raw_equal"], item["fixed"]), (713, 709))
        self.assertEqual(item["raw_sha256"], r.digest(raw))
        linked = r.inspect(self.image, self.compiled)
        self.assertEqual(item["placed_sha256"], r.digest(linked))
        self.assertEqual((PACKET / "placed.bin").read_bytes(), linked)

    def test_control_and_native(self):
        name, _, fields, frame = self.compiled
        control = (name, bytes.fromhex(self.doc["control_raw"]), fields, frame)
        nat = self.doc["native"]
        native = (nat["symbol"], bytes.fromhex(nat["raw"]), nat["fields"])
        offsets = r.negatives(self.image, self.compiled, control, native)
        self.assertEqual(offsets, self.doc["control_fixed_diff"])
        self.assertEqual(len(offsets), 30)
        with self.assertRaisesRegex(ValueError, "counts"):
            r.inspect(self.image, control)

    def test_swapped_bindings(self):
        _, raw, fields, _ = self.compiled
        symbols = self.doc["bindings"]
        for pair in ((0x64df480, 0x64df4a0), (0x2307f50, 0x23000a0)):
            swapped = {s: pair[1-pair.index(v)] if v in pair else v for s, v in symbols.items()}
            with self.subTest(pair=pair):
                self.assertNotEqual(r.place(raw, fields, swapped), self.image.body(r.START, r.SIZE))

    def test_no_fixed_patch(self):
        _, raw, fields, _ = self.compiled
        linked = r.place(raw, fields, self.doc["bindings"])
        movable = {p for row in fields for p in range(row["offset"], row["offset"] + 4)}
        self.assertEqual(len(movable), 80)
        self.assertTrue(all(a == b for i, (a, b) in enumerate(zip(raw, linked)) if i not in movable))
        for pos in range(r.SIZE):
            trial = bytearray(raw)
            trial[pos] ^= 1
            if pos in movable:
                with self.assertRaisesRegex(ValueError, "field template"):
                    r.place(trial, fields, self.doc["bindings"])
            else:
                self.assertNotEqual(r.compare(trial, linked, fields)["equal_non_relocation_bytes"], 709)

    def test_field_templates(self):
        _, raw, fields, _ = self.compiled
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
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, key):
                r.inspect(self.image, bad)


if __name__ == "__main__":
    unittest.main()
