"""MIT. Static checks and corruption controls for RE-006-node115-orderbook-perp-rest-match."""
import copy
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-006-node115-orderbook-perp-rest-match"
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
from registry_history import packet_row  # noqa: E402
spec = importlib.util.spec_from_file_location("obrest_census", PKT / "census.py")
census = importlib.util.module_from_spec(spec)
spec.loader.exec_module(census)
SIZE = 1397


class PerpRestMatch(unittest.TestCase):
    def setUp(self):
        self.doc = json.loads((PKT / "windows.json").read_text())
        self.bodies = (PKT / "bodies.bin").read_bytes()

    def refuse(self, doc, bodies=None):
        with self.assertRaises(ValueError):
            census.verify(doc=doc, bodies=bodies, quiet=True)

    def test_windows_verify(self):
        self.assertEqual(census.verify(quiet=True), (3, 3 * SIZE, 3804))
        self.assertEqual([(w["start"], w["end"]) for w in self.doc["windows"]],
                         [(a, a + SIZE) for a in (0x2c2c5c0, 0x5568a80, 0x5569000)])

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
        reg = census.load_registry(ROOT)["windows"]
        rows = {w["id"]: packet_row(self, w, PKT.name) for w in reg if w["id"].startswith(census.PREFIX)}
        self.assertEqual(rows, {w["id"]: w for w in self.doc["windows"]})


if __name__ == "__main__":
    unittest.main()
