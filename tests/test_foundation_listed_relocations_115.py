"""RE-001 #3906. Replay the Foundation placements and corrupt their inputs."""
from contextlib import redirect_stdout
from io import StringIO
import json
from pathlib import Path
import runpy
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-i3906-listed-relocations"
replay = runpy.run_path(str(PACKET / "replay.py"))


class FoundationListedRelocations(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = json.loads((PACKET / "records.json").read_bytes())
        cls.rows = cls.doc["records"]

    def test_full_fdes(self):
        with redirect_stdout(StringIO()):
            blob, doc = replay["measure"]([r["prior_candidate"] for r in self.rows])
        self.assertEqual(doc, self.doc)
        self.assertEqual(blob, (PACKET / "placed.bin").read_bytes())
        self.assertEqual(len(blob), 24861)
        self.assertEqual(sum(len(r["fields"]) for r in self.rows), 650)
        self.assertEqual(sum(r["raw_equal_bytes"] for r in self.rows), 22336)
        self.assertEqual(len({r["start"] for r in self.rows}), 21)

    def test_call_destination_and_overlap(self):
        row = next(r for r in self.rows if any(f["kind"] == 4 for f in r["fields"]))
        field = next(f for f in row["fields"] if f["kind"] == 4)
        place = replay["place"]
        w = row["prior_candidate"]
        raw = replay["audit"]["load_source_bytes"](dict(w, size=w["end"] - w["start"]))
        original = place(w["start"], raw, row["fields"])
        shifted = dict(field, destination=hex(int(field["destination"], 16)+1))
        changed = [shifted if f == field else f for f in row["fields"]]
        self.assertNotEqual(place(w["start"], raw, changed), original)
        with self.assertRaisesRegex(SystemExit, "overlapping"):
            place(w["start"], raw, [field, field])
        corrupt = bytearray(raw)
        corrupt[field["offset"]] ^= 1
        with self.assertRaisesRegex(SystemExit, "nonzero"):
            place(w["start"], corrupt, row["fields"])

    def test_tls_controls(self):
        relax = replay["relax"]
        self.assertEqual(relax(bytes.fromhex("4c8b0d")), bytes.fromhex("49c7c1"))
        self.assertEqual(relax(bytes.fromhex("4c0315")), bytes.fromhex("4d8d92"))
        for bad in ("480325", "498b05", "480005", "488b04"):
            with self.assertRaises(SystemExit):
                relax(bytes.fromhex(bad))
        field = next(f for r in self.rows for f in r["fields"] if f["kind"] == 23)
        with self.assertRaisesRegex(SystemExit, "TLS offset"):
            replay["place"](0, bytes(4), [dict(field, offset=0, tls_offset=field["tls_offset"]+1)])
