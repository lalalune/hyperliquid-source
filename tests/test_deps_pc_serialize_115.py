"""Controls for the original and inlined Pc rmp serializer comparison (node #115 0x2bbb0b0, 0x2bbb250; issue #11389)."""
import copy
import json
from pathlib import Path
import runpy
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-node115-deps-pc-serialize"


class PcSerializeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.m = runpy.run_path(str(PACKET / "census.py"))
        cls.doc = json.loads((PACKET / "census.json").read_bytes())
        cls.blob = (PACKET / "bodies.bin").read_bytes()

    def rejects(self, edit):
        doc = copy.deepcopy(self.doc)
        edit(doc)
        with self.assertRaises(ValueError):
            self.m["verify"](doc, self.blob)

    def test_partial_comparison(self):
        rows = self.m["verify"](self.doc, self.blob)
        self.assertEqual(rows, [("0x2bbb0b0", 403, 351, 8), ("0x2bbb250", 680, 628, 8),
                                ("0x537ebf0", 403, 359, 8), ("0x537e940", 680, 639, 8),
                                ("0x3694d30", 403, 359, 8), ("0x3695200", 680, 639, 8)])
        prim = {r["start"]: r for r in self.doc["records"]}
        for c in self.doc["copies"]:
            p = prim[c["primary"]]
            self.assertEqual(c["non_relocation_difference_offsets"], p["non_relocation_difference_offsets"])
            self.assertEqual(c["source_body_sha256"], p["source_body_sha256"])
        for r in self.doc["records"]:
            self.assertFalse(r["relocation_qualified"])
            self.assertEqual(r["target_field_names"], ["p", "P", "c"])

    def test_tampering_is_rejected(self):
        self.rejects(lambda d: d["records"][0].update(raw_equal_bytes=352))
        self.rejects(lambda d: d["records"][1]["non_relocation_difference_offsets"].pop())
        self.rejects(lambda d: d["records"][0].update(target_field_names=["p", "q", "c"]))
        self.rejects(lambda d: d["records"][1]["relocations"].pop())
        self.rejects(lambda d: d["records"][0].update(end=d["records"][0]["end"] - 1))
        self.rejects(lambda d: d["copies"][0].update(raw_equal_bytes=360))
        self.rejects(lambda d: d["copies"][2].update(component="abci"))
        self.rejects(lambda d: d["copies"].pop())

    def test_original_rows(self):
        shard = json.loads((ROOT / "research/byte-windows/deps-pc-serialize.json").read_bytes())
        self.assertEqual(shard["windows"], self.m["windows"](self.doc))
        for w in shard["windows"]:
            self.assertIn("partial", w["label"])
        self.assertEqual([w["component"] for w in shard["windows"]], ["abci"] * 4 + ["exchange"] * 2)

    def test_registered_writer_bodies_and_frames(self):
        packet = PACKET.parent / "RE-002-node115-pc-field-writers"
        replay = runpy.run_path(str(packet / "compare.py"))
        replay["main"]([])
        registry = json.loads((ROOT / "research/byte-windows.json").read_bytes())
        self.assertNotIn(replay["PREVIOUS"], registry["shards"])
        self.assertNotIn(replay["REL"] + "/windows.json", registry["shards"])
        for name in ("bodies.bin", "census.json"):
            path = replay["REL"] + "/" + name
            self.assertEqual(registry["evidence_sha256"][path], self.m["digest"]((ROOT / path).read_bytes()))

        # The replacement supplies only the four ABCI writer placements.
        placed = PACKET.parent / "RE-009-node115-i3923-pair-a"
        prefix = placed.relative_to(ROOT).as_posix()
        self.assertEqual(registry["shards"].count(prefix + "/windows.json"), 1)
        for name in ("linked-code.bin", "records.json"):
            path = prefix + "/" + name
            self.assertEqual(registry["evidence_sha256"][path], self.m["digest"]((ROOT / path).read_bytes()))
        before = json.loads((packet / "windows.json").read_bytes())["windows"]
        after = json.loads((placed / "windows.json").read_bytes())["windows"]
        self.assertEqual([w.get("prior_candidate", w) for w in after[4:]], before[4:])
        self.assertEqual([w["prior_candidate"] for w in after[:4]], before[:4])
        blob = (placed / "linked-code.bin").read_bytes()
        offset = 0
        for row, prior in zip(after[:4], before[:4]):
            for key in ("id", "target", "component", "start", "end", "target_body_sha256"):
                self.assertEqual(row[key], prior[key])
            self.assertNotIn("relocations", row)
            self.assertEqual(row["evidence"], prefix + "/records.json")
            length = prior["end"] - prior["start"]
            self.assertEqual(row["source"], dict(path=prefix + "/linked-code.bin", encoding="binary",
                                                   offset=offset, length=length, body_sha256=prior["target_body_sha256"]))
            self.assertEqual(self.m["digest"](blob[offset:offset+length]), prior["target_body_sha256"])
            offset += length
        self.assertEqual((offset, len(blob)), (2166, 2166))

    def test_census_accepts_only_the_rust_disambiguator(self):
        packet = PACKET.parent / "RE-002-node115-pc-field-writers"
        replay = runpy.run_path(str(packet / "compare.py"))
        doc = json.loads((packet / "census.json").read_bytes())
        first = doc["records"][0]
        first["symbol"] = self.m["SYMBOL"] + "17h0123456789abcdefE"
        replay["check_census"](replay["encoded"](doc))
        first["start"] += 1
        with self.assertRaises(ValueError):
            replay["check_census"](replay["encoded"](doc))
        first["start"] -= 1
        first["symbol"] += "X"
        with self.assertRaises(ValueError):
            replay["check_census"](replay["encoded"](doc))


if __name__ == "__main__":
    unittest.main()
