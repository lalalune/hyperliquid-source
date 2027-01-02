"""Controls for the #115 revm InvalidTransaction Display and Crypto default-method links (issue #11389)."""
import copy
from pathlib import Path
import runpy
import json
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-node115-vendored-p20-revm-crypto-display"


class RevmCryptoDisplayTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.m = runpy.run_path(str(PACKET / "census.py"))
        cls.doc = json.loads((PACKET / "census.json").read_text(encoding='utf-8'))
        cls.blob = (PACKET / "bodies.bin").read_bytes()

    def rejects(self, edit):
        doc = copy.deepcopy(self.doc)
        edit(doc)
        with self.assertRaises(ValueError):
            self.m["verify"](doc, self.blob)

    def test_records(self):
        t = self.m["verify"](self.doc, self.blob)
        self.assertEqual((t["fdes"], t["bytes"], t["raw_equal_bytes"], t["linked_fields"]), (3, 1453, 1276, 51))
        self.assertEqual(t["shifted_controls_rejected"], 51)
        self.assertEqual([r["replaces"] for r in self.doc["records"]], [None, None, None])

    def test_jump_table(self):
        first = self.doc["records"][0]
        table = [f for f in first["relocations"] if "jump_targets" in f]
        self.assertEqual(len(table), 1)
        self.assertEqual(len(table[0]["jump_targets"]), 33)
        self.rejects(lambda d: [f for f in d["records"][0]["relocations"] if "jump_targets" in f][0]
                     ["jump_targets"].__setitem__(0, 24))

    def test_edits_are_rejected(self):
        first = lambda d: d["records"][0]
        last = lambda d: d["records"][-1]
        self.rejects(lambda d: first(d).update(end=first(d)["end"] - 1))
        self.rejects(lambda d: first(d).update(raw_equal_bytes=first(d)["raw_equal_bytes"] + 1))
        self.rejects(lambda d: first(d)["relocations"][1].update(offset=first(d)["relocations"][1]["offset"] + 1))
        self.rejects(lambda d: first(d)["relocations"][1].update(masked_sha256="0" * 64))
        self.rejects(lambda d: last(d)["relocations"][0].update(referent=last(d)["relocations"][0]["referent"] + 16))
        self.rejects(lambda d: d["records"].insert(1, d["records"][0]))

    def test_registry_rows(self):
        from byte_progress import load_registry
        node = [w for w in load_registry(ROOT)["windows"] if w["target"] == "node115"]
        live = {w["id"]: w for w in node}
        for w in self.m["windows"](self.doc, {}):
            actual = live[w["id"]]
            for key in ("start", "end", "target_body_sha256", "dependency", "component", "source", "label"):
                self.assertEqual(actual[key], w[key])
            self.assertEqual(sum(int(x["start"]) < w["end"] and w["start"] < int(x["end"]) for x in node), 1)


if __name__ == "__main__":
    unittest.main()
