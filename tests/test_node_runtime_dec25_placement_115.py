"""RE-012 #3927: replay the original objects and reject incorrect placements."""
import importlib.util
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-012-i3927-node-runtime-dec25-placement"
spec = importlib.util.spec_from_file_location("runtime_placement", PACKET / "place.py")
p = importlib.util.module_from_spec(spec)
spec.loader.exec_module(p)
sys.path.insert(0, str(ROOT / "tests"))
from replaced_rows import ReplacedRows  # noqa: E402


class RuntimePlacement(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.blob, cls.doc = p.replay()
        cls.rows = cls.doc["records"]

    def test_stored_results(self):
        self.assertEqual(self.blob, (PACKET / "placed.bin").read_bytes())
        self.assertEqual(self.doc, json.loads((PACKET / "comparison.json").read_bytes()))
        self.assertEqual(sum(r["raw_equal_before"] for r in self.rows), 16318)
        self.assertEqual(sum(r["raw_equal_after"] for r in self.rows), 18387)
        self.assertEqual([len(r["placements"]) for r in self.rows], [72, 38, 60, 70, 151, 151])

    def test_registry_keeps_original_inputs(self):
        original = p.verifier(p.PACKETS[0])
        db = original.byte_progress.load_registry(ROOT)
        chain = ReplacedRows(ROOT, db)
        live = {w["id"]: w for w in db["windows"]}
        path = (PACKET / "placed.bin").relative_to(ROOT).as_posix()
        for r in self.rows:
            w = chain.pinned(live[r["id"]], lambda x: x["source"]["path"] == path)
            self.assertEqual(w["component"], "node-runtime")
            self.assertTrue(chain.compare(w)["raw_equal"])
            self.assertFalse(w.get("relocations"))
            old = w["prior_candidate"]
            self.assertEqual(old["source"]["body_sha256"], r["object_sha256"])
            self.assertEqual(chain.compare(old)["raw_equal_bytes"], r["raw_equal_before"])

    def test_two_placements_of_one_object(self):
        first, second = self.rows[-2:]
        self.assertEqual(first["object_sha256"], second["object_sha256"])
        self.assertEqual(second["source_offset"], first["source_offset"] + first["length"])
        self.assertNotEqual(first["source_body_sha256"], second["source_body_sha256"])

    def test_each_field_matters(self):
        for r in self.rows:
            body = (PACKET.parent / r["original"] / "bodies.bin").read_bytes()
            fields = r["placements"]
            at = r["source_offset"]
            target = self.blob[at:at + len(body)]
            for i, field in enumerate(fields):
                wrong = fields.copy()
                wrong[i] = dict(field, address=field["address"] + 1)
                self.assertNotEqual(p.place(body, r["start"], wrong), target)
            with self.assertRaises(ValueError):
                p.place(body, r["start"], fields + fields[:1])

    def test_duplicate_slot_is_not_interchangeable(self):
        for r in self.rows:
            body = (PACKET.parent / r["original"] / "bodies.bin").read_bytes()
            fields = r["placements"]
            for i, field in enumerate(fields):
                if field["address"] not in p.ALIASES.values():
                    continue
                addr, = (k for k, v in p.ALIASES.items() if v == field["address"])
                other = {0x5A8C0F0: 0x64E4CA8, 0x1689420: 0x64DF6C8}[addr]
                with self.assertRaises(ValueError):
                    p.resolve(dict(field, width=4, addend=-4),
                              dict(offset=field["offset"], destination=hex(addr), symbol="local"),
                              {addr: [other]})
                wrong = fields.copy()
                wrong[i] = dict(field, address=other)
                at = r["source_offset"]
                self.assertNotEqual(p.place(body, r["start"], wrong), self.blob[at:at + len(body)])

    def test_tls_rejects_other_register(self):
        r = self.rows[3]
        body = bytearray((PACKET.parent / r["original"] / "bodies.bin").read_bytes())
        tls = [f for f in r["placements"] if f["kind"] == 22]
        self.assertEqual(len(tls), 2)
        body[tls[0]["offset"] - 1] ^= 8
        with self.assertRaises(ValueError):
            p.place(body, r["start"], r["placements"])
