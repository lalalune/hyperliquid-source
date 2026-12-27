"""Rebuild the #115 RPC constructor and check its ownership and cleanup evidence."""
import copy
import json
from pathlib import Path
import runpy
import unittest

from replaced_rows import packet_rows

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-008-i3926-rpc-store-constructor"
V = runpy.run_path(str(PACKET / "verify.py"))
PLAN, LINK = V["plan"], V["link"]


class StoreConstructor(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        V["inputs"]()
        cls.node = LINK.Bindings(LINK.elf.load_target())
        cls.bodies = (PACKET / "bodies.bin").read_bytes()
        cls.doc = json.loads((PACKET / "records.json").read_bytes())
        cls.rows = {r["start"]: r for r in cls.doc["records"]}

    def body(self, row):
        offset = row["source_offset"]
        return self.bodies[offset:offset + row["end"] - row["start"]]

    def test_compiler_and_link_replay(self):
        bodies, doc = V["rebuild"](self.node)
        self.assertEqual(bodies, self.bodies)
        self.assertEqual(json.loads(json.dumps(doc)), self.doc)
        V["verify"](self.node, self.bodies, self.doc)
        self.assertEqual(len(self.rows), 23)
        self.assertEqual(sum(len(r["relocations"]) for r in self.rows.values()), 205)
        self.assertEqual(sum(r["raw_equal"] for r in self.rows.values()), 5035)
        self.assertEqual(self.doc["baseline"]["bytes"], 1127)
        self.assertEqual(self.doc["controls"][1]["changes"], [[466, 136, 135]])

    def test_single_bit_and_extent_controls(self):
        for row in self.rows.values():
            source = self.body(row)
            for bad in (source[1:], source + b"\0", source[1:] + b"\0"):
                with self.assertRaises(ValueError):
                    V["check_record"](self.node, row, bad)
            for pos in range(len(source)):
                altered = bytearray(source)
                altered[pos] ^= 1
                with self.assertRaisesRegex(ValueError, "placement|compiler relocation"):
                    V["check_record"](self.node, row, altered)

    def test_wrong_edges_and_fields(self):
        for row in self.rows.values():
            for i in range(len(row["relocations"])):
                for key in ("destination", "addend", "kind", "offset", "width"):
                    bad = copy.deepcopy(row)
                    bad["relocations"][i][key] ^= 1
                    with self.assertRaises(ValueError, msg=f"{row['start']:#x} field {i} {key}"):
                        V["check_record"](self.node, bad, self.body(row))

    def test_exception_routes(self):
        for va, sites in zip(PLAN.NEW, [19, 8, 7], strict=True):
            original = self.rows[va]
            self.assertEqual(len(original["unwind"]["sites"]), sites)
            for key in ("table", "cfa", "cie"):
                damaged = copy.deepcopy(original)
                damaged["unwind"][key] = damaged["unwind"][key][:-2]
                with self.assertRaises(ValueError):
                    V["check_record"](self.node, damaged, self.body(original))
        # Substitute launch unwind for Once unwind. Only the latter releases
        # the still-local job before cleaning the sender and stores.
        ctor = copy.deepcopy(self.rows[PLAN.CTOR])
        sites = ctor["unwind"]["sites"]
        offsets = [s[2] for s in sites]
        first, second = offsets.index(0x396), offsets.index(0x3B0)
        sites[first][2], sites[second][2] = sites[second][2], sites[first][2]
        with self.assertRaisesRegex(ValueError, "exception routes"):
            V["check_record"](self.node, ctor, self.body(ctor))

    def test_registered_once(self):
        from byte_progress import load_registry
        registry = load_registry(ROOT)
        for va in PLAN.NEW:
            r = self.rows[va]
            row, = [w for w in registry["windows"]
                    if w["target"] == "node115" and w["start"] < r["end"] and va < w["end"]]
            self.assertEqual((row["start"], row["end"]), (va, r["end"]))
            row, = packet_rows(ROOT, [row], PACKET.name)
            self.assertEqual(row["source"]["offset"], r["source_offset"])
            self.assertEqual(row["source"]["body_sha256"], LINK.digest(self.body(r)))
            for name in (row["evidence"], row["source"]["path"]):
                self.assertEqual(registry["evidence_sha256"][name], LINK.digest((ROOT / name).read_bytes()))
            pointer = row["relocations"]["pointer"]
            self.assertEqual(self.doc[pointer[0]][pointer[1]][pointer[2]], r["relocations"])
            if va == PLAN.CTOR:
                old = row["prior_candidate"]
                self.assertEqual(old["comparison_mode"], "extent-mismatch")
                self.assertEqual(old["source"]["length"], 1127)
                self.assertEqual(old["source"]["body_sha256"], self.doc["baseline"]["sha256"])
            else:
                self.assertEqual(row["dependency"], "rust-core")


if __name__ == "__main__":
    unittest.main()
