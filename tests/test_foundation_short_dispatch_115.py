"""#3906. Recheck complete FDEs, dispatch tables and compiled evidence on node #115."""
from copy import deepcopy
from hashlib import sha256
from pathlib import Path
import json
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from bole_rate115 import load_image, SHA256
from byte_progress import compare, load_registry

PACKET = Path("research/work-items/RE-001-i3906-error-bytes-dispatch")
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


class ShortDispatch(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = load_image()
        cls.rel = {a: v for a, k, v, s in cls.image.relocations() if k == 8 and s == 0}
        cls.doc = json.loads((ROOT/PACKET/"records.json").read_bytes())
        cls.tables = {t["address"]: t for t in cls.doc["tables"]}
        cls.blob = (ROOT/PACKET/"bodies.bin").read_bytes()
        registry = load_registry(ROOT)
        cls.pins = registry["evidence_sha256"]
        cls.reg = {w["id"]: w for w in registry["windows"]}
        cls.prior = {int(x, 16): y for x, y in (line.split() for line in
                     (ROOT/PACKET/"already.tsv").read_text().splitlines()[1:])}

    def raw(self, va, n):
        start = self.image.offset(va)
        return self.image.blob[start:start+n]

    def words(self, va, n):
        return [self.rel.get(va+8*i, w) for i, w in enumerate(
                struct.unpack("<" + n*"Q", self.raw(va, 8*n)))]

    def test_table_bindings(self):
        self.assertEqual(len(self.tables), 195)
        for base, table in self.tables.items():
            words = table["words"]
            self.assertEqual(self.words(base, len(words)), words)
            if table["family"] == "static":
                self.assertEqual(words[1:3], [0x161be20, 0x161bd80])
                disp, = struct.unpack("<i", self.raw(words[0]+22, 4))
                self.assertEqual(words[0]+26+disp, base)
            else:
                self.assertEqual(self.words(words[5], 4), words[:3]+[words[4]])
                disp, = struct.unpack("<i", self.raw(words[7]+6, 4))
                self.assertEqual(words[7]+10+disp, table["type_addr"])
                self.assertEqual(sha256(self.raw(table["type_addr"], 16)).hexdigest(),
                                 table["type_sha256"])

    def check_slots(self, row):
        self.assertTrue(row["slots"])
        for base, slot, name in row["slots"]:
            self.assertEqual(self.rel[base + 8*slot], row["start"])
            self.assertEqual(self.tables[base]["words"][slot], row["start"])
            self.assertIn(name, row["role"].split("/"))
            if self.tables[base]["family"] == "static":
                self.assertEqual({3: "static_is_unique", 4: "static_drop"}[slot], name)
            else:
                self.assertEqual({6: "source", 8: "description", 9: "cause", 10: "provide"}[slot],
                                 name.split("::")[-1])

    def test_roles_and_wrong_slots(self):
        for r in self.doc["records"]:
            self.check_slots(r)
            bad = deepcopy(r)
            bad["slots"][0][1] = 0
            with self.assertRaises((AssertionError, KeyError)):
                self.check_slots(bad)
        # The same three-byte code serves different roles in distinct tables.
        self.assertEqual({r["role"] for r in self.doc["records"]
                          if self.raw(r["start"], r["end"]-r["start"]) == bytes.fromhex("31c0c3")},
                         {"cause", "source", "cause/source", "static_is_unique"})

    def test_bytes_and_ownership(self):
        self.assertEqual(self.doc["target_sha256"], TARGET)
        self.assertEqual(SHA256, TARGET)
        self.assertFalse(self.doc["captured_binary_executed"])
        for name in ("records.json", "bodies.bin"):
            self.assertEqual(self.pins[str(PACKET/name)], sha256((ROOT/PACKET/name).read_bytes()).hexdigest())
        totals = [0, 0, 0]
        for i, r in enumerate(self.doc["records"]):
            a, e, off = r["start"], r["end"], r["source_offset"]
            self.assertEqual(self.image.exact_fde(a), (a, e))
            source = self.blob[off:off+e-a]
            target = self.raw(a, e-a)
            self.assertEqual(sha256(source).hexdigest(), r["source_body_sha256"])
            self.assertEqual(sha256(target).hexdigest(), r["target_body_sha256"])
            result = compare(source, target, r["relocations"])
            self.assertEqual(result, r["comparison"])
            self.assertTrue(result["relocation_qualified"])
            bad = bytes([target[0] ^ 1]) + target[1:]
            self.assertFalse(compare(source, bad, r["relocations"])["relocation_qualified"])
            w = self.reg[self.prior.get(a, r["id"])]
            self.assertEqual((w["start"], w["end"], w["target_body_sha256"]), (a, e, r["target_body_sha256"]))
            self.assertEqual((w["component"], w["dependency"]), ("foundation", r["dependency"]))
            if a in self.prior:
                self.assertNotIn(r["id"], self.reg)
                continue
            # Later operand placements may preserve this source under prior_candidate.
            while w["source"]["body_sha256"] != r["source_body_sha256"] and "prior_candidate" in w:
                prior = w["prior_candidate"]
                w = {k: v for k, v in w.items() if k != "prior_candidate"} | prior
            self.assertEqual(w["source"], dict(path=str(PACKET/"bodies.bin"), offset=off, length=e-a,
                                              encoding="binary", body_sha256=r["source_body_sha256"]))
            self.assertEqual(w["relocations"], dict(path=str(PACKET/"records.json"),
                                                   pointer=["records", i, "relocations"]))
            totals[0] += 1
            totals[1] += e-a
            totals[2] += result["raw_equal_bytes"]
        self.assertEqual(totals, [73, 216, 204])
        self.assertEqual(len(self.prior), 169)
        self.assertEqual(len(self.doc["excluded"]), 43)


if __name__ == "__main__":
    unittest.main()
