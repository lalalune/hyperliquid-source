"""MIT. Static checks and corruption controls for RE-006-node115-orderbook-link-cgu-a-match."""
import copy
import importlib.util
import json
import unittest
from pathlib import Path

from replaced_rows import packet_rows

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-006-node115-orderbook-link-cgu-a-match"
spec = importlib.util.spec_from_file_location("linka_census", PKT / "census.py")
census = importlib.util.module_from_spec(spec)
spec.loader.exec_module(census)


class LinkCguAMatch(unittest.TestCase):
    def setUp(self):
        self.doc = json.loads((PKT / "windows.json").read_text())
        self.bodies = (PKT / "bodies.bin").read_bytes()

    def verify(self, doc=None, bodies=None):
        return census.ws.verify(doc=doc or self.doc, bodies=bodies, quiet=True)

    def refuse(self, doc=None, bodies=None):
        with self.assertRaises(ValueError):
            self.verify(doc, bodies)

    def test_windows_verify(self):
        self.assertEqual(self.verify(), (2, 2122, 1950))
        self.assertEqual([(w["start"], w["end"]) for w in self.doc["windows"]],
                         [(0x23cd2d0, 0x23cd6f5), (0x23cd700, 0x23cdb25)])

    def test_flipped_byte_is_refused(self):
        masked = {r["offset"] + k for r in self.doc["relocations"][0] for k in range(4)}
        at = next(i for i in range(200, 1061) if i not in masked)
        bad = bytearray(self.bodies)
        bad[at] ^= 1
        doc = copy.deepcopy(self.doc)
        doc["summary"]["bodies_bin_sha256"] = census.ws.sha(bytes(bad))
        doc["windows"][0]["source"]["body_sha256"] = census.ws.sha(bytes(bad[:1061]))
        self.refuse(doc, bytes(bad))

    def test_dropped_relocation_is_refused(self):
        doc = copy.deepcopy(self.doc)
        doc["relocations"][0].pop(0)
        self.refuse(doc)

    def test_shifted_window_is_refused(self):
        doc = copy.deepcopy(self.doc)
        doc["windows"][0]["end"] -= 1
        self.refuse(doc)

    def test_swapped_twins_are_refused(self):
        doc = copy.deepcopy(self.doc)
        a, b = doc["windows"]
        a["source"], b["source"] = b["source"], a["source"]
        self.refuse(doc)

    def test_registered(self):
        rows = {w["id"]: w for w in census.ws.registry_rows()}
        for w in self.doc["windows"]:
            self.assertEqual(packet_rows(ROOT, [rows[w["id"]]], "RE-006-node115-orderbook-link-cgu-a-match"), [w])


if __name__ == "__main__":
    unittest.main()
