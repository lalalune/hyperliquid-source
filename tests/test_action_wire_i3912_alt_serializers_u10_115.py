"""Offline replay of RE-005-i3912-alt-serializers-u10 (RE-010 harness, default features, 10 codegen units)."""
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
from replaced_rows import unfilled  # noqa: E402
PACKET = ROOT / "research/work-items/RE-005-i3912-alt-serializers-u10"
spec = importlib.util.spec_from_file_location("alt_serializers_u10", PACKET / "rebuild.py")
packet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packet)
R = packet.R


class AltSerializersU10(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = R.Image(R.NODE.read_bytes())
        cls.doc = json.loads((PACKET / "comparison.json").read_text())
        cls.data = (PACKET / "bodies.bin").read_bytes()

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-005-i3912-alt-serializers-u10/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'comparison.json', 'offline.log', 'rebuild.py'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            if line.strip():
                want, rel = line.split()
                self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), want, rel)

    def test_every_record_replays(self):
        total = R.measure(self.image, self.doc["records"], self.data)
        self.assertEqual(total["functions"], len(self.doc["records"]))
        self.assertEqual(self.doc["target_sha256"], R.SHA)
        self.assertEqual(self.doc["build"], dict(features="", units=10, path=str(packet.FIXED)))

    def test_registered_set(self):
        new = [r for r in self.doc["records"] if r["start"] in self.doc["registered"]]
        self.assertEqual(len(new), 21)
        self.assertEqual(sum(r["end"] - r["start"] for r in new), 16190)
        own = [r for r in new if R.own(r["symbol"])]
        self.assertEqual((len(own), sum(r["end"] - r["start"] for r in own)), (9, 6684))

    def test_changed_body_is_rejected(self):
        record = copy.deepcopy(self.doc["records"][0])
        data = bytearray(self.data)
        masked = {f["offset"] + i for f in record["relocations"] for i in range(4)}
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
        starts = set(self.doc["registered"])
        rows = (unfilled(w) if w["start"] in starts else w for w in reg["windows"])
        mine = {w["start"]: w for w in rows if w["source"]["path"].startswith(packet.REL + "/")}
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
        self.assertIn("accepted by RE-010 search: 3526", log)
        self.assertIn("build reproduces 26 stored records", log)


if __name__ == "__main__":
    unittest.main()
