"""Controls for the #115 rust_decimal 1.36.0 string-parser links (issue #11389)."""
import copy
from pathlib import Path
import runpy
import json
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-node115-vendored-p20-rust-decimal-str"


class RustDecimalStrTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.m = runpy.run_path(str(PACKET / "census.py"))
        cls.doc = json.loads((PACKET / "census.json").read_text())
        cls.blob = (PACKET / "bodies.bin").read_bytes()

    def rejects(self, edit):
        doc = copy.deepcopy(self.doc)
        edit(doc)
        with self.assertRaises(ValueError):
            self.m["verify"](doc, self.blob)

    def test_records(self):
        t = self.m["verify"](self.doc, self.blob)
        self.assertEqual((t["fdes"], t["bytes"], t["raw_equal_bytes"], t["linked_fields"]), (14, 531, 418, 31))
        self.assertEqual(t["shifted_controls_rejected"], 30)
        replaced = sorted(r["replaces"] for r in self.doc["records"] if r["replaces"])
        self.assertEqual(replaced, ["node115-dcopy-5c424a0", "node115-dcopy-5c424f0", "node115-dcopy-5c43b40"])

    def test_edits_are_rejected(self):
        first = lambda d: d["records"][0]
        fn = lambda d: next(r for r in d["records"] if r["start"] == 0x5C43B40)
        self.rejects(lambda d: first(d).update(end=first(d)["end"] - 1))
        self.rejects(lambda d: first(d).update(raw_equal_bytes=first(d)["raw_equal_bytes"] + 1))
        self.rejects(lambda d: first(d)["relocations"][0].update(offset=first(d)["relocations"][0]["offset"] + 1))
        self.rejects(lambda d: first(d)["relocations"][0].update(masked_sha256="0" * 64))
        self.rejects(lambda d: fn(d)["relocations"][1].update(referent=fn(d)["relocations"][1]["referent"] + 16))
        self.rejects(lambda d: fn(d)["relocations"][1].update(masked_sha256="0" * 64))
        self.rejects(lambda d: d["records"].insert(1, d["records"][0]))
        self.rejects(lambda d: first(d).update(symbol="_ZN4core3fmt5write17h0E"))

    def test_registry_rows(self):
        from byte_progress import load_registry
        node = [w for w in load_registry(ROOT)["windows"] if w["target"] == "node115"]
        live = {w["id"]: w for w in node}
        for w in self.m["windows"](self.doc, {r["replaces"]: None for r in self.doc["records"]}):
            actual = live[w["id"]]
            for key in ("start", "end", "target_body_sha256", "dependency", "component", "source"):
                self.assertEqual(actual[key], w[key])
            self.assertEqual(sum(x["start"] < w["end"] and w["start"] < x["end"] for x in node), 1)
        self.assertFalse({i for i in live if i.startswith("node115-dcopy-5c4")} &
                         {"node115-dcopy-5c424a0", "node115-dcopy-5c424f0", "node115-dcopy-5c43b40"})


if __name__ == "__main__":
    unittest.main()
