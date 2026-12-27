"RE-006: node #115 perp-book order quote 0x556c460 / 0x556c920."
import copy
import importlib.util
import json
import unittest
from pathlib import Path

from replaced_rows import packet_rows

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-006-node115-orderbook-perp-order-quote"


def load_census():
    spec = importlib.util.spec_from_file_location("re006_obpq_census", PACKET / "census.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class OrderbookPerpOrderQuote(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.census = load_census()
        cls.doc = json.loads((PACKET / "windows.json").read_text())
        cls.bodies = (PACKET / "bodies.bin").read_bytes()

    def fails(self, doc=None, bodies=None):
        with self.assertRaises(ValueError):
            self.census.verify(doc=doc or self.doc, bodies=bodies or self.bodies, quiet=True)

    def test_every_window_is_an_exact_extent_match(self):
        sm = self.doc["summary"]
        self.assertEqual(self.census.verify(quiet=True), (2, 756, 718))
        self.assertEqual((sm["windows"], sm["bytes"], sm["raw_equal_bytes"]), (2, 756, 718))

    def test_registry_agrees_with_packet(self):
        rows = self.census.registry_rows()
        for w in self.doc["windows"]:
            with self.subTest(start=hex(w["start"])):
                hits = [r for r in rows if r["start"] < w["end"] and w["start"] < r["end"]]
                self.assertEqual([r["id"] for r in hits], [w["id"]])
                self.assertEqual(packet_rows(ROOT, hits, PACKET.name), [w])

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
        t = self.census.TARGETS["0x556c460"]
        old = t["call_site"]
        try:
            t["call_site"] = "0x5863386"
            self.fails()
        finally:
            t["call_site"] = old


if __name__ == "__main__":
    unittest.main()
