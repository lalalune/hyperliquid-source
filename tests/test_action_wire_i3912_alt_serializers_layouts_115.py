"""Offline replay of RE-005-i3912-alt-serializers-layouts (RE-010 harness, Token placed per layout)."""
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-005-i3912-alt-serializers-layouts"
spec = importlib.util.spec_from_file_location("alt_serializers_layouts", PACKET / "rebuild.py")
packet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packet)
R = packet.R
NAMES = ["heavy-2", "heavy-4", "heavy-5im", "heavy-13", "spot-3", "uo-2", "uo-3"]


class AltSerializersLayouts(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = R.Image(R.NODE.read_bytes())
        cls.doc = json.loads((PACKET / "comparison.json").read_text())
        cls.data = (PACKET / "bodies.bin").read_bytes()

    def test_manifest(self):
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            if line.strip():
                want, rel = line.split()
                self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), want, rel)

    def test_every_record_replays(self):
        total = R.measure(self.image, self.doc["records"], self.data)
        self.assertEqual(total["functions"], len(self.doc["records"]))
        self.assertEqual(self.doc["target_sha256"], R.SHA)
        self.assertEqual(self.doc["layouts"], packet.LAYOUTS)
        self.assertEqual([x["name"] for x in packet.LAYOUTS], NAMES)

    def test_registered_set(self):
        new = [r for r in self.doc["records"] if r["start"] in self.doc["registered"]]
        self.assertEqual(len(new), 12)
        self.assertEqual(sum(r["end"] - r["start"] for r in new), 10501)
        own = [r for r in new if R.own(r["symbol"])]
        self.assertEqual((len(own), sum(r["end"] - r["start"] for r in own)), (7, 7881))

    def test_callee_audit_leaves_out_copies(self):
        withdrawn, _ = R.reuse_withdrawn(self.doc["records"])
        self.assertEqual(sorted(withdrawn & set(r["start"] for r in self.doc["records"])),
                         [0x4721b60, 0x47226f0, 0x4724710, 0x4724b10, 0x472cc90])
        self.assertFalse(withdrawn & set(self.doc["registered"]))

    def test_changed_body_is_rejected(self):
        record = copy.deepcopy(self.doc["records"][0])
        data = bytearray(self.data)
        masked = set(f["offset"] + i for f in record["relocations"] for i in range(4))
        fixed = sorted(set(range(record["end"] - record["start"])) - masked)
        data[record["source_offset"] + fixed[0]] ^= 0xFF
        with self.assertRaises(ValueError):
            R.measure(self.image, [record], bytes(data))

    def test_changed_literal_is_rejected(self):
        records = copy.deepcopy(self.doc["records"])
        record = next(r for r in records if r["basis"] == "literals")
        field = next(w for w in record["refers"] if w[0] == "bytes")
        field[1] = field[1][:-2] + ("00" if field[1][-2:] != "00" else "01")
        with self.assertRaises(ValueError):
            R.measure(self.image, records, self.data)

    def test_windows_registered(self):
        reg = R.load_registry(ROOT)
        mine = {}
        for active in reg["windows"]:
            w = packet.layout_candidate(active)
            if w:
                self.assertNotIn(w["start"], mine)
                mine[w["start"]] = w
        original = mine[0x36ab130]
        self.assertFalse(packet.overlaps(packet.taken_spans(), original["start"], original["end"]))
        changed = dict(original, end=original["end"] + 1, prior_candidate=original,
                       source={"path": "other/placed.hex"})
        with self.assertRaisesRegex(ValueError, "different target"):
            packet.layout_candidate(changed)
        self.assertEqual(sorted(mine), sorted(self.doc["registered"]))
        for w in mine.values():
            if "dependency" in w:
                self.assertEqual((w["component"], w["dependency"]), ("foundation", "vendored-crates"))
            else:
                self.assertEqual(w["component"], "action-wire")
        top = json.loads((ROOT / "research/byte-windows.json").read_text())
        for name in ("comparison.json", "bodies.bin"):
            self.assertEqual(top["evidence_sha256"][packet.REL + "/" + name],
                             hashlib.sha256((PACKET / name).read_bytes()).hexdigest())

    def test_offline_log(self):
        log = (PACKET / "offline.log").read_text()
        self.assertIn("registered functions, bytes: 12 10501", log)
        self.assertIn("records equal True registered equal True bodies equal True 17", log)


if __name__ == "__main__":
    unittest.main()
