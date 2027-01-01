"""Recheck the layout stand-in packets (RE-002-i3929-core-*) against the captured node #115 bytes."""
from hashlib import sha256
import csv
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
ITEMS = ROOT / "research/work-items"
sys.path[:0] = [str(ROOT / "tools"), str(ITEMS / "RE-002-i3929-core-sort-layouts")]
from byte_progress import compare, load_registry
import layout_match

PACKETS = sorted(p.parent for p in sorted(ITEMS.glob("RE-002-i3929-core-*/packet.json")))


class CoreLayoutPackets(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.t = layout_match.Target()
        cls.registry = load_registry(ROOT)
        cls.windows = {w["id"]: w for w in cls.registry["windows"]}

    def packets(self):
        for p in PACKETS:
            with self.subTest(packet=p.name):
                yield p, json.loads((p / "packet.json").read_text()), json.loads((p / "records.json").read_text())

    def test_records_match_registry_and_target(self):
        for p, cfg, doc in self.packets():
            self.assertEqual(doc["target_sha256"], layout_match.SHA)
            self.assertFalse(doc["captured_binary_executed"])
            bodies, placed = (p / "bodies.bin").read_bytes(), (p / "placed.bin").read_bytes()
            for name in ("placed.bin", "records.json"):
                pin = self.registry["evidence_sha256"][(p / name).relative_to(ROOT).as_posix()]
                self.assertEqual(pin, sha256((p / name).read_bytes()).hexdigest())
            ids = {i for i in self.windows if i.startswith(cfg["prefix"])}
            self.assertEqual(ids, {r["id"] for r in doc["records"]})
            for r in doc["records"]:
                w, n = self.windows[r["id"]], r["length"]
                self.assertEqual((w["start"], w["end"], w["target_body_sha256"]), (r["start"], r["start"] + n, r["target_sha256"]))
                target = self.t.rd(r["start"], n)
                body = bodies[r["body_offset"]:r["body_offset"] + n]
                linked = placed[r["placed_offset"]:r["placed_offset"] + n]
                self.assertEqual(sha256(body).hexdigest(), r["body_sha256"])
                self.assertEqual(sha256(linked).hexdigest(), r["placed_sha256"])
                fields = [{k: f[k] for k in layout_match.KEYS} for f in r["fields"]]
                self.assertTrue(compare(body, target, fields)["relocation_qualified"], r["id"])
                result = compare(linked, target, r["unplaced"])
                self.assertTrue(result["relocation_qualified"], r["id"])
                self.assertEqual(result["raw_equal_bytes"], r["raw_equal_bytes"])
                masked = {f["offset"] + k for f in fields for k in range(4)}
                bad = bytearray(target)
                bad[next(o for o in range(n) if o not in masked)] ^= 0xFF
                self.assertFalse(compare(body, bytes(bad), fields)["relocation_qualified"])

    def test_operands_resolve_to_the_recorded_symbols(self):
        for p, cfg, doc in self.packets():
            address = {}
            for r in doc["records"]:
                for f in r["fields"]:
                    at = r["start"] + f["offset"]
                    to = at + struct.unpack("<i", self.t.rd(at, 4))[0] - f["addend"]
                    if f["slot"]:
                        self.assertEqual(to, int(f["slot"], 16))
                        to = self.t.rel[to]
                    self.assertEqual(hex(to) if isinstance(to, int) else to, f["dest"], r["id"])
                    if f["class"] == "import":
                        self.assertEqual(address.setdefault(f["symbol"], f["dest"]), f["dest"])

    @unittest.skipUnless((ROOT / "work/index/node-115-fde.tsv").is_file(), "make fde-index output not present")
    def test_complete_fdes(self):
        with open(ROOT / "work/index/node-115-fde.tsv") as fh:
            fde = {int(x["start_va"], 16): int(x["end_va"], 16) for x in csv.DictReader(fh, delimiter="\t")}
        for p, cfg, doc in self.packets():
            for r in doc["records"]:
                self.assertEqual(fde.get(r["start"]), r["end"], r["id"])
                for f in r["fields"]:
                    if f["class"] in ("function", "standin"):
                        self.assertIn(int(f["dest"], 16), fde)


if __name__ == "__main__":
    unittest.main()
