"RE-006: node #115 four-address link 0x55c1110 / 0x2c51ab0 / 0x55c1580 (unmatched same-extent candidates)."
import copy
import importlib.util
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from replaced_rows import ReplacedRows  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-006-node115-orderbook-link4"
# This packet matched the three functions since. Its rows keep the candidates as prior_candidate.
MATCHED_BY = "research/work-items/RE-004-node115-address-link/records.json"


def load_census():
    spec = importlib.util.spec_from_file_location("re006_oblink4_census", PACKET / "census.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class OrderbookLink4(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.census = load_census()
        cls.doc = json.loads((PACKET / "windows.json").read_text())
        cls.bodies = (PACKET / "bodies.bin").read_bytes()
        rows = cls.census.registry_rows()
        def _unwrap_to_matched(r):
            cur = r
            while cur and cur.get("evidence") != MATCHED_BY:
                cur = cur.get("prior_candidate")
            return cur
        cls.matched = [m for r in rows if (m := _unwrap_to_matched(r)) is not None]
        cls.census.registry_rows = lambda: [m["prior_candidate"] if (m := _unwrap_to_matched(r)) is not None else r for r in rows]

    def fails(self, doc=None, bodies=None):
        with self.assertRaises(ValueError):
            self.census.verify(doc=doc or self.doc, bodies=bodies or self.bodies, quiet=True)

    def test_every_window_is_a_labelled_same_extent_candidate(self):
        sm = self.doc["summary"]
        self.assertEqual(self.census.verify(quiet=True), (3, 3396, 3244))
        self.assertEqual((sm["windows"], sm["bytes"], sm["raw_equal_bytes"]), (3, 3396, 3244))
        for w, rec in zip(self.doc["windows"], self.doc["records"]):
            self.assertEqual(rec["non_relocation_difference_offsets"], [13, 645, 699, 706, 708])
            self.assertIn("unmatched same-extent candidate", w["label"])
            self.assertEqual(w["component"], "assets")

    def test_replacing_rows_match_the_target(self):
        registry = json.loads((ROOT / "research/byte-windows.json").read_text())
        follow = ReplacedRows(ROOT, registry)
        self.assertEqual([(r["start"], r["end"]) for r in self.matched], sorted((w["start"], w["end"]) for w in self.doc["windows"]))
        for r in self.matched:
            self.assertTrue(follow.compare(r)["relocation_qualified"])

    def test_registry_agrees_with_packet(self):
        rows = self.census.registry_rows()
        for w in self.doc["windows"]:
            with self.subTest(start=hex(w["start"])):
                hits = [r for r in rows if r["start"] < w["end"] and w["start"] < r["end"]]
                self.assertEqual([r["id"] for r in hits], [w["id"]])
                self.assertEqual(hits[0], w)

    def test_flipped_byte_fails(self):
        bad = bytearray(self.bodies)
        masked = {k for r in self.doc["relocations"][0] for k in range(r["offset"], r["offset"] + 4)}
        off = next(k for k in range(len(bad) // 2, len(bad)) if k not in masked)
        bad[off] ^= 1
        doc = copy.deepcopy(self.doc)
        doc["summary"]["bodies_bin_sha256"] = self.census.sha(bytes(bad))
        for x in doc["windows"]:
            o = x["source"]["offset"]
            x["source"]["body_sha256"] = self.census.sha(bytes(bad[o:o + x["end"] - x["start"]]))
        self.fails(doc, bytes(bad))

    def test_shifted_window_fails(self):
        doc = copy.deepcopy(self.doc)
        doc["windows"][0]["start"] += 1
        self.fails(doc)

    def test_wrong_call_site_fails(self):
        t = self.census.TARGETS["0x55c1110"]
        old = t["call_site"]
        try:
            t["call_site"] = "0x50d389f"
            self.fails()
        finally:
            t["call_site"] = old


if __name__ == "__main__":
    unittest.main()
