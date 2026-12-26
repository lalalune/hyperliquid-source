"""Check the archived delay cleanup and reject incorrect state or destination data."""
from copy import deepcopy
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import unittest

PACKET = Path("research/work-items/RE-001-i3906-delay-cleanup")
spec = spec_from_file_location("delay_cleanup", PACKET / "replay.py")
r = module_from_spec(spec)
spec.loader.exec_module(r)


class DelayCleanup(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = r.load_target()
        cls.doc = json.loads((PACKET / "records.json").read_bytes())
        cls.compiled = {}
        for item in cls.doc["records"]:
            frame = deepcopy(item["frame"])
            for key in ("cie", "cfa", "lsda"):
                if frame[key] is not None:
                    frame[key] = bytes.fromhex(frame[key])
            if frame["sites"] is not None:
                frame["sites"] = list(map(tuple, frame["sites"]))
                frame["types"] = tuple(frame["types"])
                frame["filters"] = {int(k): tuple(v) for k, v in frame["filters"].items()}
            cls.compiled[item["start"]] = (item["symbol"], bytes.fromhex(item["raw"]), item["fields"], frame)

    def test_registered_extent(self):
        r.context(self.image)
        self.assertEqual(self.doc["target_sha256"], r.SHA256)
        self.assertEqual(self.doc["bindings"], r.bindings(self.compiled))
        self.assertEqual(self.doc["commands"], [r.DEP, r.MAIN])
        for source in ("delay.rs", "scheduler.rs"):
            self.assertEqual(self.doc["sources"][source], r.digest((PACKET / source).read_bytes()))
        self.assertEqual([x["start"] for x in self.doc["records"] if x["registered_here"]], [r.RECORD])
        for item in self.doc["records"]:
            va = item["start"]
            linked = r.inspect(self.image, va, self.compiled)
            self.assertEqual(item["end"], va + len(linked))
            self.assertEqual(item["raw_sha256"], r.digest(self.compiled[va][1]))
            self.assertEqual(item["placed_sha256"], r.digest(linked))
            if va == r.RECORD:
                self.assertEqual((PACKET / "placed.bin").read_bytes(), linked)

    def test_wrong_outer(self):
        _, raw, fields, _ = self.compiled[r.RECORD]
        control = bytes.fromhex(self.doc["control_raw"])
        self.assertEqual((raw[15], control[15]), (3, 2))
        stats = r.compare(control, self.image.body(r.RECORD, 406), fields)
        self.assertEqual(list(stats["non_relocation_difference_offsets"]), [15])

    def test_arc_swap(self):
        bad = deepcopy(self.compiled)
        fields = bad[r.RECORD][2]
        fields[2]["symbol"], fields[3]["symbol"] = fields[3]["symbol"], fields[2]["symbol"]
        with self.assertRaisesRegex(ValueError, "placement"):
            r.inspect(self.image, r.RECORD, bad)

    def test_field_template(self):
        _, raw, fields, _ = self.compiled[r.RECORD]
        bad = bytearray(raw)
        bad[291] = 1
        with self.assertRaisesRegex(ValueError, "field template"):
            r.place(r.RECORD, bad, fields, r.bindings(self.compiled))
        for key, value in (("kind", 2), ("addend", 0), ("width", 1)):
            changed = deepcopy(fields)
            changed[4][key] = value
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "RELA type"):
                r.place(r.RECORD, raw, changed, r.bindings(self.compiled))

    def test_unwind(self):
        for key in ("cie", "cfa", "lsda", "sites", "filters"):
            bad = deepcopy(self.compiled)
            bad[r.RECORD][3][key] = None
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, key):
                r.inspect(self.image, r.RECORD, bad)


if __name__ == "__main__":
    unittest.main()
