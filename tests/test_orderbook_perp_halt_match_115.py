"""MIT. Static checks and corruption controls for RE-006-node115-orderbook-perp-halt-match."""
import copy
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-006-node115-orderbook-perp-halt-match"
sys.path.insert(0, str(ROOT / "tools"))
spec = importlib.util.spec_from_file_location("obhalt_census", PKT / "census.py")
census = importlib.util.module_from_spec(spec)
spec.loader.exec_module(census)
SIZE = 1297


class PerpHaltMatch(unittest.TestCase):
    def setUp(self):
        self.doc = json.loads((PKT / "windows.json").read_text())
        self.bodies = (PKT / "bodies.bin").read_bytes()

    def refuse(self, doc, bodies=None):
        with self.assertRaises(ValueError):
            census.verify(doc=doc, bodies=bodies, quiet=True)

    def test_windows_verify(self):
        self.assertEqual(census.verify(quiet=True), (2, 2 * SIZE, 2201))
        self.assertEqual([(w["start"], w["end"]) for w in self.doc["windows"]],
                         [(a, a + SIZE) for a in (0x54c9c70, 0x54ca190)])

    def test_flipped_byte_is_refused(self):
        masked = {r["offset"] + k for r in self.doc["relocations"][0] for k in range(4)}
        bad = bytearray(self.bodies)
        bad[next(i for i in range(200, SIZE) if i not in masked)] ^= 1
        doc = copy.deepcopy(self.doc)
        doc["summary"]["bodies_bin_sha256"] = census.sha(bytes(bad))
        for w in doc["windows"]:
            o = w["source"]["offset"]
            w["source"]["body_sha256"] = census.sha(bytes(bad[o:o + SIZE]))
        with self.assertRaisesRegex(ValueError, "compare failed"):
            census.verify(doc=doc, bodies=bytes(bad), quiet=True)

    def test_dropped_relocation_is_refused(self):
        doc = copy.deepcopy(self.doc)
        doc["relocations"][0].pop(0)
        self.refuse(doc)

    def test_shifted_window_is_refused(self):
        doc = copy.deepcopy(self.doc)
        doc["windows"][0]["end"] -= 1
        self.refuse(doc)

    def test_other_layout_body_is_refused(self):
        doc = copy.deepcopy(self.doc)
        a, b = doc["windows"][:2]
        self.assertNotEqual(a["source"]["body_sha256"], b["source"]["body_sha256"])
        a["source"], b["source"] = b["source"], a["source"]
        self.refuse(doc)

    def test_registered(self):
        from packet_files import as_registered
        reg = census.load_registry(ROOT)["windows"]
        mine = [w for w in reg if w["id"].startswith(census.PREFIX)]
        rows = {w["id"]: w for w in as_registered(mine, PKT.name)}
        self.assertEqual(rows, {w["id"]: w for w in self.doc["windows"]})


if __name__ == "__main__":
    unittest.main()
