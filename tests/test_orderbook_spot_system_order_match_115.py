"""MIT. Static checks and corruption controls for RE-006-node115-orderbook-spot-system-order-match."""
import copy
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
from replaced_rows import packet_rows  # noqa: E402
PKT = ROOT / "research/work-items/RE-006-node115-orderbook-spot-system-order-match"
sys.path.insert(0, str(ROOT / "tools"))
from packet_files import packet_row  # noqa: E402
spec = importlib.util.spec_from_file_location("obsysord_census", PKT / "census.py")
census = importlib.util.module_from_spec(spec)
spec.loader.exec_module(census)
SIZE = 1540


class SpotSystemOrderMatch(unittest.TestCase):
    def setUp(self):
        self.doc = json.loads((PKT / "windows.json").read_text())
        self.bodies = (PKT / "bodies.bin").read_bytes()

    def refuse(self, doc, bodies=None):
        with self.assertRaises(ValueError):
            census.verify(doc=doc, bodies=bodies, quiet=True)

    def test_windows_verify(self):
        self.assertEqual(census.verify(quiet=True), (3, 3 * SIZE, 4192))
        self.assertEqual([(w["start"], w["end"]) for w in self.doc["windows"]],
                         [(a, a + SIZE) for a in (0x2bedf20, 0x54c8bf0, 0x54c9200)])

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
        a, b = doc["windows"][1:3]  # 0x54c8bf0 and 0x54c9200: books at +0x3ad8 and +0x4648
        self.assertNotEqual(a["source"]["body_sha256"], b["source"]["body_sha256"])
        a["source"], b["source"] = b["source"], a["source"]
        self.refuse(doc)

    def test_registered(self):
        reg = census.load_registry(ROOT)["windows"]
<<<<<<< HEAD
        rows = {w["id"]: packet_row(w, PKT.name) for w in reg if w["id"].startswith(census.PREFIX)}
=======
        rows = [w for w in reg if w["id"].startswith(census.PREFIX)]
        rows = {w["id"]: w for w in packet_rows(ROOT, rows, PKT.name)}
>>>>>>> origin/main
        self.assertEqual(rows, {w["id"]: w for w in self.doc["windows"]})


if __name__ == "__main__":
    unittest.main()
