"""Node #115 Stream::peer_addr independent operand placement."""
from pathlib import Path
import runpy
import unittest

PACKET = Path(__file__).resolve().parents[1] / "research/work-items/RE-012-node115-transport-peer-placement"
probe = runpy.run_path(str(PACKET / "rebuild.py"))


class PeerPlacement(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.row = probe["replay"]()
        cls.raw = bytes.fromhex(cls.row["object"]["source"])
        cls.fields = cls.row["object"]["fields"]
        cls.pred = cls.row["prediction"]
        cls.dest = cls.pred["destinations"]
        cls.linked = bytes.fromhex((PACKET / "placed.hex").read_text())

    def test_entire_peer_address_fde(self):
        self.assertEqual(self.row["before"]["raw_equal_bytes"], 94)
        self.assertEqual(self.row["raw_equal_bytes"], 110)
        self.assertEqual(len(self.pred["locations"]), 8)
        self.assertEqual(len(self.pred["conversions"]), 11)
        self.assertEqual(probe["place"](self.raw, self.fields, self.dest), self.linked)
        for i in range(len(self.raw)):
            damaged = bytearray(self.raw)
            damaged[i] ^= 1
            if any(f["offset"] <= i < f["offset"]+4 for f in self.fields):
                with self.assertRaisesRegex(ValueError, "relocation field"):
                    probe["place"](damaged, self.fields, self.dest)
            else:
                self.assertNotEqual(probe["place"](damaged, self.fields, self.dest), self.linked)

    def test_other_candidates_and_redirects(self):
        for index, destination in enumerate(self.dest):
            alternatives = {1: self.pred["conversions"], 2: self.pred["locations"]}.get(index, [])
            for wrong in set(alternatives + [destination+1]) - {destination}:
                redirected = list(self.dest)
                redirected[index] = wrong
                self.assertNotEqual(probe["place"](self.raw, self.fields, redirected), self.linked)
        with self.assertRaisesRegex(ValueError, "ambiguous"):
            probe["closest"]([self.row["start"]-8, self.row["start"]+8])

    def test_wrong_field_or_extent(self):
        with self.assertRaisesRegex(ValueError, "extent"):
            probe["place"](self.raw[:-1], self.fields, self.dest)
        for key in ["addend", "kind", "offset"]:
            fields = [dict(f) for f in self.fields]
            fields[0][key] += 1
            with self.assertRaisesRegex(ValueError, "relocation"):
                probe["place"](self.raw, fields, self.dest)
