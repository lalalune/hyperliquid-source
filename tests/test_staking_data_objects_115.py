"""RE-008-node115-staking-data-objects: replay of the compiled data objects, with corrupted inputs refused."""
import copy
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-008-node115-staking-data-objects"
spec = importlib.util.spec_from_file_location("staking_data_objects", PACKET / "place.py")
place = importlib.util.module_from_spec(spec)
spec.loader.exec_module(place)


@unittest.skipUnless((ROOT / "artifacts/node/115/hl-node").is_file(), "node 115 not present")
class StakingDataObjects(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.node, cls.doc, cls.out = place.replay()
        cls.records = json.loads((PACKET / "records.json").read_text())["records"]

    def put(self, x):
        return place.place(self.node, self.doc["owners"], x, self.doc["objects"])

    def refused(self, x, what):
        with self.assertRaises((ValueError, SystemExit, KeyError, IndexError), msg=what):
            self.put(x)

    def test_records_payload_and_shard(self):
        keep = {r["va"] for r in self.records}
        records, payload = place.build(self.node, self.doc, self.out, keep)
        self.assertEqual(records, self.records)
        tables = json.loads((PACKET / "records.json").read_text())["pointer_tables"]
        self.assertEqual(tables, json.loads(json.dumps(place.pointer_tables(self.out), sort_keys=True)))
        self.assertFalse({t["va"] for t in tables} & {r["va"] for r in records})
        self.assertEqual(payload, (PACKET / "placed.bin").read_bytes())
        rows = json.loads((ROOT / place.SHARD).read_text())["data_windows"]
        self.assertEqual(rows, place.shard_rows(records, payload, place.PACKET + "/records.json"))
        last = 0
        for r in records:
            self.assertGreaterEqual(r["va"], last)
            last = r["va"] + r["size"]

    def test_every_object_has_a_matched_reader_or_a_pointer(self):
        for x in self.doc["objects"]:
            named = any(s[1] == "data" and x["start"] <= s[2] < x["start"] + x["size"]
                        for y in self.doc["objects"] for s in y["links"])
            self.assertTrue(x["users"] or named, hex(x["start"]))

    def test_changed_compiled_bytes_are_refused(self):
        for x in self.doc["objects"]:
            for at in {0, x["size"] // 2, x["size"] - 1}:
                y = copy.copy(x)
                raw = bytearray.fromhex(x["raw"])
                raw[at] ^= 1
                y["raw"] = raw.hex()
                self.refused(y, f"{x['start']:#x}+{at}")

    def test_moved_objects_and_fields_are_refused(self):
        slots = {s[2] for y in self.doc["objects"] for s in y["links"]}
        for x in self.doc["objects"]:
            moved = x["start"] + x["align"]
            # two neighbouring one-letter keys can be equal, each with its own pointer slot
            if x["users"] or moved not in slots or self.node.read(moved, x["size"]).hex() != x["raw"]:
                self.refused(dict(x, start=moved), "moved")
            if x["users"]:
                u = list(x["users"][0])
                u[1] += 1
                self.refused(dict(x, users=[u]), "field offset")
            for i, s in enumerate(x["links"]):
                links = copy.deepcopy(x["links"])
                links[i][2] += 1
                self.refused(dict(x, links=links), "pointer slot")
                self.refused(dict(x, links=x["links"][:i] + x["links"][i + 1:]), "missing slot")
            for i, c in enumerate(x["cells"][:4]):
                cells = copy.deepcopy(x["cells"])
                cells[i][2] += 1
                self.refused(dict(x, cells=cells), "table cell")

    def test_changed_owner_is_refused(self):
        for va, o in self.doc["owners"].items():
            fields = {p + i for p, k, _, _ in o["rows"] for i in range(place.WIDTH[k])}
            at = next(i for i in range(o["size"]) if i not in fields)
            raw = bytearray.fromhex(o["raw"])
            raw[at] ^= 1
            with self.assertRaises(ValueError):
                place.check_owner(self.node, int(va), dict(o, raw=raw.hex()))
            with self.assertRaises(ValueError):
                place.check_owner(self.node, int(va), dict(o, rows=o["rows"][1:]))

    def test_unwind_records(self):
        rows = json.loads((PACKET / "unwind.json").read_text())
        self.assertEqual([hex(r["start"]) for r in rows], ["0x241d410", "0x36c93c0", "0x3c3c260", "0x4159450", "0x4224b30"])
        place.check_unwind(rows)
        for i in range(len(rows)):
            bad = copy.deepcopy(rows)
            program = bytearray.fromhex(bad[i]["compiled"]["cfa"])
            program[1] ^= 1
            bad[i]["compiled"]["cfa"] = program.hex()
            with self.assertRaises(ValueError):
                place.check_unwind(bad)

    def test_components(self):
        rows = [r.split("\t") for r in (PACKET / "referents.tsv").read_text().splitlines()[1:]]
        self.assertEqual([int(r[0], 16) for r in rows], [r["va"] for r in self.records])
        shard = json.loads((ROOT / place.SHARD).read_text())["data_windows"]
        self.assertEqual([r[3] for r in rows], [w["component"] for w in shard])

spec_engine = importlib.util.spec_from_file_location("staking_data_objects_engine", PACKET / "engine.py")
engine = importlib.util.module_from_spec(spec_engine)
spec_engine.loader.exec_module(engine)


class Gotpc32FieldWidth(unittest.TestCase):
    """R_X86_64_GOTPC32 (26) is a 4-byte field, as place.WIDTH records: the bytes after it still count."""

    def matched(self, body, want):
        class Obj:
            rels = {1: [(2, 26, 0, -4)]}

            def __init__(self):
                self.syms = [("f", 2, 1, 1, 0, len(body))]

            def body(self, sec):
                return body

        class Node:
            def read(self, va, n):
                return want

        return engine.masked_equal(Obj(), 0, Node(), 0x1000, len(body))

    def test_bytes_after_gotpc32_field_count(self):
        body = bytes([0x48, 0x8b, 1, 2, 3, 4, 0x90, 0x90])
        # only the 4 field bytes differ: still a match
        self.assertIsNotNone(self.matched(body, bytes([0x48, 0x8b, 9, 9, 9, 9, 0x90, 0x90])))
        # a byte after the field differs: not a match
        self.assertIsNone(self.matched(body, bytes([0x48, 0x8b, 1, 2, 3, 4, 0x91, 0x90])))


if __name__ == "__main__":
    unittest.main()
