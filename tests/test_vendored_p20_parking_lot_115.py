"""Controls for the #115 parking_lot 0.12.3 RwLock exclusive slow-path links (issue #11389)."""
import copy
from pathlib import Path
import runpy
import json
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-node115-vendored-p20-parking-lot"


class ParkingLotRwLockTests(unittest.TestCase):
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

    def field(self, doc, pred):
        return next(f for r in doc["records"] for f in r["relocations"] if pred(f))

    def test_records(self):
        t = self.m["verify"](self.doc, self.blob)
        self.assertEqual((t["fdes"], t["bytes"], t["raw_equal_bytes"], t["linked_fields"]), (2, 6225, 5904, 81))
        self.assertEqual((t["shifted_controls_rejected"], t["thread_local_fields"], t["static_fields"],
                          t["import_fields"]), (76, 3, 6, 16))
        self.assertEqual([r["start"] for r in self.doc["records"]], [0x5BB2440, 0x5BB35F0])

    def test_edits_are_rejected(self):
        first = lambda d: d["records"][0]
        self.rejects(lambda d: first(d).update(end=first(d)["end"] - 1))
        self.rejects(lambda d: first(d).update(raw_equal_bytes=first(d)["raw_equal_bytes"] + 1))
        self.rejects(lambda d: d["records"].insert(1, d["records"][0]))
        self.rejects(lambda d: self.field(d, lambda f: f["link"] == "tls").update(tls_offset=-1232))
        self.rejects(lambda d: self.field(d, lambda f: f["link"] == "tls").update(relaxation="tlsgd-gd-le"))
        self.rejects(lambda d: self.field(d, lambda f: f.get("import") == "memcpy").update(symbol="memmove"))
        self.rejects(lambda d: self.field(d, lambda f: f["link"] == "static").update(
            referent=self.field(d, lambda f: f["link"] == "static")["referent"] + 8))
        self.rejects(lambda d: self.field(d, lambda f: f["link"] == "function").update(masked_sha256="0" * 64))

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
