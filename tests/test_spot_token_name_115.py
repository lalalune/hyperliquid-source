"""Reject changed relocation, data and cold-branch evidence in the spot name model."""
from copy import deepcopy
from importlib.util import module_from_spec, spec_from_file_location
import json
from pathlib import Path
import unittest

PACKET = Path("research/work-items/RE-004-i3908-spot-token-name")
spec = spec_from_file_location("spot_token_name", PACKET / "replay.py")
r = module_from_spec(spec)
spec.loader.exec_module(r)


class SpotTokenName(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = r.load_target()
        cls.doc = json.loads((PACKET / "records.json").read_bytes())
        cls.raw = bytes.fromhex(cls.doc["raw"])
        cls.fields = cls.doc["fields"]
        cls.frame = deepcopy(cls.doc["frame"])
        for key in ("cie", "cfa"):
            cls.frame[key] = bytes.fromhex(cls.frame[key])

    def test_full_window(self):
        doc = self.doc
        linked = r.inspect(self.image, self.raw, self.fields, self.frame, doc["data"])
        self.assertEqual(linked, (PACKET / "placed.bin").read_bytes())
        self.assertEqual((doc["start"], doc["end"], doc["target_sha256"]), (r.VA, r.END, r.SHA256))
        self.assertEqual(doc["command"], r.FLAGS)
        self.assertEqual(doc["raw_sha256"], r.digest(self.raw))
        self.assertEqual(doc["placed_sha256"], r.digest(linked))
        self.assertEqual(doc["source_sha256"], r.digest((PACKET / r.SOURCE).read_bytes()))
        self.assertEqual(doc["bindings"], list(map(list, r.FIELDS)))
        self.assertEqual({int(k): v for k, v in doc["slots"].items()}, r.SLOTS)

    def test_cold_order(self):
        control = self.doc["control"]
        wrong = bytes.fromhex(control["raw"])
        stats = r.compare(wrong, self.image.body(r.VA, 331), control["fields"])
        self.assertEqual(list(stats["non_relocation_difference_offsets"]), control["fixed_diff"])
        self.assertEqual(control["fixed_diff"][:2], [61, 144])
        self.assertEqual(control["fields"][7]["offset"], 291)
        with self.assertRaisesRegex(ValueError, "RELA"):
            r.place(wrong, control["fields"])

    def test_relocations(self):
        for index, key, value in ((0, "kind", 4), (1, "symbol", "_rjem_malloc"),
                                  (2, "addend", 0), (6, "offset", 222), (7, "width", 8)):
            bad = deepcopy(self.fields)
            bad[index][key] = value
            with self.subTest(index=index), self.assertRaisesRegex(ValueError, "RELA"):
                r.place(self.raw, bad)
        bad = bytearray(self.raw)
        bad[34] ^= 1
        with self.assertRaisesRegex(ValueError, "field template"):
            r.place(bad, self.fields)

    def test_literal_and_location(self):
        for key, value in (("fmt", "012dc000"), ("file", "spot_meta.rs"), ("line", 120), ("column", 34)):
            with self.subTest(key=key), self.assertRaises(ValueError):
                r.context(self.image, {**self.doc["data"], key: value})

    def test_unwind_padding(self):
        for p in (0, 10, -4, -1):
            cfa = bytearray(self.frame["cfa"])
            cfa[p] ^= 1
            with self.subTest(offset=p), self.assertRaisesRegex(ValueError, "CFA"):
                r.check_frame({**self.frame, "cfa": bytes(cfa)}, self.image.frame(r.VA))


if __name__ == "__main__":
    unittest.main()
