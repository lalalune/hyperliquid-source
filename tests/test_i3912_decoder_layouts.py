"""Offline replay of the further #115 Action decoder unit layouts (RE-005, issue 3912)."""
import csv
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-005-i3912-decoders-unit-layouts"
MOVED = ROOT / "research/work-items/RE-001-node115-function-owners/moved-windows.tsv"
spec = importlib.util.spec_from_file_location("i3912_decoder_layouts", PACKET / "rebuild.py")
packet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packet)
base = packet.base


class DecoderLayouts(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = base.Image(base.NODE.read_bytes())
        cls.document = json.loads((PACKET / "comparison.json").read_text())
        cls.records = base.unpack(cls.document)
        cls.data = (PACKET / "bodies.bin").read_bytes()
        shard = json.loads(base.SHARD.read_text())["windows"]
        prefix = packet.REL + "/"
        cls.windows = []
        for w in shard:
            cur = w
            while cur and not cur["source"]["path"].startswith(prefix):
                cur = cur.get("prior_candidate")
            if cur:
                cls.windows.append(cur)

    def test_every_record_replays(self):
        total = base.measure(self.image, self.records, self.data)
        self.assertEqual(total["functions"], len(self.records))

    def test_changed_code_is_rejected(self):
        record = self.records[0]
        at = record["source_offset"]
        changed = self.data[:at] + bytes([self.data[at] ^ 1]) + self.data[at + 1:]
        with self.assertRaisesRegex(ValueError, "source body"):
            base.measure(self.image, [record], changed)

    def test_every_record_names_a_build_of_this_packet(self):
        names = {name + "-" + str(units) for name, _, units in packet.BUILDS}
        self.assertTrue(all(r["build"] in names for r in self.document["records"]))
        for _, harness, _ in packet.BUILDS:
            self.assertTrue((ROOT / harness / "Cargo.toml").is_file(), harness)

    def test_registered_windows_are_the_records(self):
        expected = packet.windows(self.image, self.records)
        # The function-owners packet records windows later moved to another component.
        moves = {}
        for r in csv.DictReader(MOVED.open(newline=""), delimiter="\t"):
            moves.setdefault(r["window_id"], []).append(r)  # a window can move twice
        # A row kept as prior_candidate still has the owner it was replaced with.
        rows = [dict(w) for w in self.windows]
        for w in expected + rows:
            for move in moves.get(w["id"], ()):
                if (w["component"], w.get("dependency", "")) == (move["old_component"], move["old_dependency"]):
                    w["component"] = move["new_component"]
                    w.pop("dependency", None)
                    if move["new_dependency"]:
                        w["dependency"] = move["new_dependency"]
        self.assertEqual(rows, expected)
        self.assertFalse(set(base.other_callees(self.records)) & {w["start"] for w in self.windows})

    def test_no_window_overlaps_another_packet(self):
        own = {(w["start"], w["end"]) for w in self.windows}
        taken = [span for span in packet.others() if span not in own]
        for w in self.windows:
            self.assertFalse(any(a < w["end"] and w["start"] < b for a, b in taken), hex(w["start"]))

    def test_no_drop_glue_is_registered(self):
        self.assertFalse(any("drop_in_place" in r["symbol"] for r in self.records))


if __name__ == "__main__":
    unittest.main()
