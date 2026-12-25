"""RE-009 #3923. Replay the retained code and data placements without rebuilding Rust."""
import hashlib
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, compare_data
from elf_index import sections

PACKET = ROOT / "research/work-items/RE-009-node115-abci-locus-enum-map"


def sha(body):
    return hashlib.sha256(body).hexdigest()


class LocusVisitors(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = json.loads((PACKET / "records.json").read_bytes())
        cls.code = (PACKET / "bodies.bin").read_bytes()
        cls.tables = (PACKET / "tables.bin").read_bytes()
        cls.target = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        cls.sections = {s["name"]: s for s in sections(cls.target)}
        s = cls.sections[".rela.dyn"]
        cls.relative = {address: (info, addend) for address, info, addend in struct.iter_unpack(
            "<QQq", cls.target[s["offset"]:s["offset"] + s["size"]]) if info == 8}

    def native(self, section, address, size):
        s = self.sections[section]
        k = address - s["address"]
        self.assertTrue(0 <= k and k + size <= s["size"])
        return self.target[s["offset"] + k:s["offset"] + k + size]

    def test_code_and_destination_mutations(self):
        self.assertEqual(self.doc["target_sha256"], sha(self.target))
        self.assertEqual(self.doc["wrong_slot"]["comparison"]["non_relocation_difference_offsets"], [172])
        for r in self.doc["records"]:
            start, size = r["start"], r["end"] - r["start"]
            native = self.native(".text", start, size)
            k = r["source_offset"]
            body = self.code[k:k + size]
            self.assertEqual(sha(native), r["target_body_sha256"])
            self.assertEqual(sha(body), r["source_body_sha256"])
            fields = r["relocations"]
            self.assertEqual(compare(body, native, fields), r["comparison"])
            self.assertTrue(r["comparison"]["relocation_qualified"])
            placed = bytearray(body)
            for rel, link in zip(fields, r["bindings"], strict=True):
                off = rel["offset"]
                va = int(link["target"], 16)
                self.assertEqual(placed[off:off + 4], bytes(4))
                struct.pack_into("<i", placed, off, va + rel["addend"] - start - off)
                if rel["kind"] == 9:
                    self.assertEqual(self.relative[va], (8, int(link["through"], 16)))
                changed = bytearray(native)
                changed[off] ^= 1
                self.assertTrue(compare(body, changed, fields)["relocation_qualified"])
                self.assertNotEqual(placed[off:off + 4], changed[off:off + 4])
            self.assertEqual(native, placed)
            self.assertEqual(sha(placed), r["placed_sha256"])
            placed[0] ^= 1
            self.assertFalse(compare(body, placed, fields)["relocation_qualified"])
            self.assertEqual(r["compiler_frame"]["lsda"], r["target_frame"]["lsda"])

    def test_switch_and_methods(self):
        rows = self.doc["tables"]
        self.assertEqual({r["address"] for r in rows}, {
            0x7B1CAC, 0x648E448, 0x648CF18, 0x6474048, 0x6474070, 0x6474020, 0x6473FD0, 0x6473FF8})
        self.assertEqual(len(self.tables), 308)
        for r in rows:
            va, n, k = r["address"], r["size"], r["source_offset"]
            native, model = self.native(r["section"], va, n), self.tables[k:k + n]
            self.assertEqual(model, native)
            if va == 0x7B1CAC:
                self.assertEqual(len(r["cells"]), 7)
                for i, cell in enumerate(r["cells"]):
                    delta, = struct.unpack_from("<i", model, i * 4)
                    self.assertEqual(va + delta, int(cell["target"], 16))
                    self.assertEqual(va + delta, 0x3B82F10 + cell["addend"] - i * 4)
                    self.assertEqual(self.native(".text", va + delta + 5, 4), i.to_bytes(4, "little"))
                continue
            self.assertEqual(n, 40)
            slots = r["relocations"]
            self.assertEqual(compare_data(model, native, slots, self.relative, va), r["comparison"])
            for method, rel in zip(r["slots"], slots, strict=True):
                self.assertEqual((method["kind"], method["addend"]), (1, 0))
                self.assertEqual((rel["offset"], rel["kind"], rel["addend"]),
                                 (method["offset"], 8, int(method["target"], 16)))
            redirected = [dict(slots[0], addend=slots[0]["addend"] + 1), *slots[1:]]
            with self.assertRaises(ValueError):
                compare_data(model, native, redirected, self.relative, va)
            with self.assertRaises(ValueError):
                compare_data(model, native, slots[1:], self.relative, va)

    def test_unique_registrations(self):
        for kind, group, section, count in [
            ("byte", "windows", "records", 2), ("data", "data_windows", "tables", 8)
        ]:
            path = ROOT / f"research/{kind}-windows/abci-locus-enum-map.json"
            rows = json.loads(path.read_bytes())[group]
            self.assertEqual(len(rows), count)
            for i, w in enumerate(rows):
                record = self.doc[section][i]
                self.assertEqual(w["component"], "abci")
                self.assertEqual(w["target_body_sha256"], record["target_body_sha256"])
                orig = w
                while orig["source"]["body_sha256"] != record["source_body_sha256"] and "prior_candidate" in orig:
                    orig = orig["prior_candidate"]
                self.assertEqual(orig["source"]["offset"], record["source_offset"])
                self.assertEqual(orig["source"]["body_sha256"], record["source_body_sha256"])
                self.assertEqual(w.get("start", w.get("address")), record.get("start", record.get("address")))
                if w.get("address") == 0x7B1CAC:
                    self.assertIsNone(w["relocations"])
                else:
                    self.assertEqual(orig["relocations"]["pointer"], [section, i, "relocations"])
            if kind == "byte":
                self.assertEqual({w["start"] for w in rows}, {0x3B82F10, 0x3C6AAD0})
                self.assertEqual(sum(w["end"] - w["start"] for w in rows), 1467)
