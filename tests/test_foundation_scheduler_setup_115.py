"""Reconstruct the #115 scheduler links without consulting the withheld operands."""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys
import unittest

import capstone as cs

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
from bole_rate115 import load_image
from byte_progress import compare, load_registry
from replaced_rows import placed_rows

HERE = Path("research/work-items/RE-002-node115-foundation-scheduler-setup")
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"


def digest(data):
    return sha256(data).hexdigest()


def load(name):
    return (ROOT / HERE / name).read_bytes()


def disp(data, p):
    return struct.unpack_from("<i", data, p)[0]


class SchedulerSetup(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.im = load_image()
        cls.base, cls.text = cls.im.text_bytes()
        cls.doc = json.loads(load("comparison.json"))
        cls.setups, cls.changes = cls.doc["records"][:36], cls.doc["records"][36:]
        cls.blob = load("placed.bin")
        cls.original = load("original.bin")
        cls.fields = cls.doc["objects"][0]["fields"]
        cls.addresses = {r["start"] for r in cls.setups}
        db = load_registry(ROOT)
        cls.windows = {w["start"]: w for w in db["windows"] if w["target"] == "node115"}
        rows = [cls.windows[r["start"]] for r in cls.doc["records"]]
        cls.windows.update((w["start"], w) for w in placed_rows(ROOT, rows, HERE.name))

    def body(self, a):
        _, b = self.im.exact_fde(a)
        return self.text[a-self.base:b-self.base]

    def test_complete_selection_and_tables(self):
        self.assertEqual(self.doc["target_sha256"], TARGET)
        self.assertEqual(digest(self.im.blob), TARGET)
        self.assertEqual(digest(self.original), "46892ebc16a0fd0652a134d3a3083df7ee8b94d574928b42c2787f2b7bb386e2")
        self.assertEqual(len(self.fields), 43)
        for kind in ("objects", "alternate_objects"):
            self.assertEqual(len({s["name"] for s in self.doc[kind]}), 15)
            for s in self.doc[kind]:
                self.assertTrue("with_scheduler" in s["name"])
                self.assertEqual([f["offset"] for f in s["fields"]], [f["offset"] for f in self.fields])
                self.assertEqual(len(s["table"]), 7)
                self.assertIn("drop_abort_handle", s["table"][5])
        pool = {a for a, end in self.im.fde_ends.items() if end-a == 1169}
        # Other 1169-byte functions may not have a TLS instruction at all.
        ordinary = set(range(1169)) - set(range(28, 31))
        for field in self.fields:
            ordinary.difference_update(range(field["offset"], field["offset"]+4))
        self.assertEqual(len(ordinary), 994)
        differences = {}
        for a in pool:
            data = self.body(a)
            differences[a] = [p for p in sorted(ordinary) if self.original[p] != data[p]]
        hits = {a for a in pool if not differences[a]}
        self.assertEqual((len(hits), len(pool)), (36, 44))
        self.assertEqual(self.addresses, hits)
        self.assertEqual(pool-hits, {r["start"] for r in self.doc["other_extents"]})
        for row in self.doc["other_extents"]:
            data = self.body(row["start"])
            self.assertEqual(row["sha256"], digest(data))
            self.assertEqual(row["unmasked"], differences[row["start"]])
        refs = self.im.relative()
        tables = {pc-40 for pc, a in refs.items() if a == 0x5a90a60}
        facts = self.doc["facts"]
        self.assertEqual(sorted(tables), facts["tables"])
        self.assertEqual(len(tables), 36)
        for t in tables:
            self.assertEqual([refs[t+8*i] for i in range(7)], facts["methods"])
            self.assertEqual(struct.unpack_from("<10Q", self.im.blob, self.im.offset(t)), (0,)*7+(88, 32, 48))
        self.assertEqual([digest(self.body(a)) for a in facts["methods"]], facts["method_hashes"])
        self.assertEqual(self.body(0x5cf9600)[3341:3348].hex(), "49c7c7d0eeffff")

    def test_place_and_perturb_all_scheduler_fields(self):
        alternate, rejected = load("alternate.bin"), load("rejected.bin")
        self.assertEqual(digest(alternate), "4702343fc5cc1ed04afb36fd51e91969c5b86f296c5ba17f0ad723623f8e867b")
        self.assertEqual(self.original[1060], 0x8d)
        self.assertEqual(alternate[1060], 0x8b)
        self.assertEqual(compare(alternate, self.original, [])["raw_difference_offsets"], [1060])
        self.assertEqual(len(rejected), 42084)
        tables = set(self.doc["facts"]["tables"])
        bodies = {a: self.body(a) for a in self.addresses}
        attempts = Counter()
        for i, r in enumerate(self.setups):
            a = r["start"]
            native = bodies[a]
            self.assertEqual(compare(self.original, native, self.fields), r["original"])
            placed = bytearray(self.original)
            for f, prediction in zip(self.fields, r["predictions"], strict=True):
                p = f["offset"]
                if p == 31:
                    self.assertEqual((f["kind"], f["relaxation"]), (22, "gottpoff-ie-le"))
                    self.assertEqual(placed[p-3:p], bytes.fromhex("4c8b3d"))
                    placed[p-3:p] = bytes.fromhex("49c7c7")
                    value = disp(self.body(0x5cf9600), 3344)
                    self.assertEqual(value, prediction)
                else:
                    dests = {x+p+4+disp(bodies[x], p) for x in self.addresses-{a}}
                    if p == 535:
                        self.assertEqual(dests, tables-{prediction})
                        self.assertEqual(len(dests), 35)
                    else:
                        self.assertEqual(dests, {prediction})
                    value = prediction-a-p-4
                self.assertEqual(placed[p:p+4], bytes(4))
                struct.pack_into("<i", placed, p, value)
            o = i*1169
            self.assertEqual(r["source_offset"], o)
            self.assertEqual(placed, native)
            self.assertEqual(self.blob[o:o+1169], placed)
            wrong = rejected[o:o+1169]
            self.assertEqual(digest(wrong), r["alternate_sha256"])
            self.assertEqual(compare(wrong, native, []), r["alternate"])
            self.assertEqual(r["alternate"]["raw_difference_offsets"], [1060])
            for f in self.fields:
                p = f["offset"]
                value = disp(placed, p)
                struct.pack_into("<i", placed, p, value+8)
                self.assertNotEqual(placed, native)
                attempts["shift"] += 1
                if p == 535:
                    for other in tables-{a+p+4+value}:
                        struct.pack_into("<i", placed, p, other-a-p-4)
                        self.assertNotEqual(placed, native)
                        attempts["table"] += 1
                struct.pack_into("<i", placed, p, value)
            for p in range(len(placed)):
                placed[p] ^= 1
                self.assertNotEqual(placed, native)
                placed[p] ^= 1
                attempts["byte"] += 1
            self.assertEqual(placed, native)
        self.assertEqual(attempts, dict(shift=1548, table=1260, byte=42084))

    def test_caller_cohorts_and_remaining_references(self):
        md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64)
        md.detail = True
        short = {a for a, w in self.windows.items() if w["end"]-a == 510 and
                 w["source"]["path"].endswith("node115-tokio-blocking-link/linked-code.bin")}
        groups = {0x64375a8: short, 0x649db00: self.addresses}
        self.assertEqual(len(short), 14)
        calls = {e["start"]: e for e in self.doc["calls"]}
        self.assertEqual(len(calls), 50)
        for a, e in calls.items():
            site, pc = e["site"], e["call"]
            self.assertEqual(self.im.location(site, self.im.relative()), ("base/src/u.rs", 531, 9))
            inst = list(md.disasm(self.body(a), a))
            refs = [op.address for op in inst for arg in op.operands if op.mnemonic == "lea"
                    and arg.type == cs.x86.X86_OP_MEM and arg.mem.base == cs.x86.X86_REG_RIP
                    and op.address+op.size+op.disp == site]
            self.assertEqual(refs, e["loads"])
            self.assertEqual(len(refs), 2)
            edges = [(op.address, op.operands[0].imm) for op in inst if op.mnemonic == "call"
                     and op.bytes[0] == 0xe8 and any(0 < op.address-p < 45 for p in refs)]
            self.assertEqual(edges, [(pc, e["observed"])])
            others = {peer["observed"] for addr, peer in calls.items() if addr != a and peer["site"] == site}
            self.assertEqual(groups[site]-others, {e["prediction"]})
            self.assertEqual(e["observed"], e["prediction"])
        previous = json.loads(load("previous.json"))
        self.assertEqual(len(previous), 27)
        for i, (old, r) in enumerate(zip(previous, self.changes, strict=True)):
            a, p = r["start"], r["offset"]
            self.assertEqual(r["prior_index"], i)
            self.assertEqual(old["id"], r["id"])
            self.assertEqual(self.windows[a]["prior_candidate"], dict(path=str(HERE / "previous.json"), pointer=[i]))
            self.assertEqual(calls[a]["call"], a+p-1)
            self.assertEqual(calls[a]["prediction"], r["prediction"])
            native = self.body(a)
            o = r["source_offset"]
            code = bytearray(self.blob[o:o+len(native)])
            masks = r["relocations"]
            self.assertEqual(len(masks), 2)
            self.assertEqual(len({a+m["offset"]+4+disp(native, m["offset"]) for m in masks}), 1)
            self.assertEqual(compare(code, native, masks), r["comparison"])
            self.assertTrue(r["comparison"]["relocation_qualified"])
            self.assertEqual(a+p+4+disp(code, p), r["prediction"])
            for dest in (groups[calls[a]["site"]]-{r["prediction"]}) | {r["prediction"]+8}:
                struct.pack_into("<i", code, p, dest-a-p-4)
                self.assertFalse(compare(code, native, masks)["relocation_qualified"])
            code[p:p+4] = bytes(4)
            self.assertEqual(digest(code), old["source"]["body_sha256"])
            ref = old["relocations"]
            base_masks = json.loads((ROOT / ref["path"]).read_bytes())
            for k in ref["pointer"]:
                base_masks = base_masks[k]
            self.assertEqual(compare(code, native, base_masks), r["original"])
            self.assertEqual([m for m in base_masks if m["offset"] != p], masks)

    def test_registration(self):
        self.assertEqual(digest(self.blob), self.doc["placed_sha256"])
        n = 0
        for i, r in enumerate(self.doc["records"]):
            a = r["start"]
            w = self.windows[a]
            self.assertEqual((w["id"], w["component"]), (r["id"], "foundation"))
            self.assertEqual(w["placement"], dict(path=str(HERE / "comparison.json"), pointer=["records", i]))
            self.assertEqual((w["source"]["path"], w["source"]["offset"]), (str(HERE / "placed.bin"), n))
            self.assertEqual(n, r["source_offset"])
            self.assertEqual(digest(self.body(a)), r["target_body_sha256"])
            n += r["end"]-a
            self.assertEqual(digest(self.blob[r["source_offset"]:n]), r["source_body_sha256"])
            self.assertEqual(w["source"]["body_sha256"], r["source_body_sha256"])
            if i < 36:
                self.assertNotIn("relocations", w)
                self.assertEqual(w["dependency"], "vendored-crates")
            else:
                self.assertNotIn("dependency", w)
                self.assertEqual(w["relocations"], dict(path=str(HERE / "comparison.json"),
                                                        pointer=["records", i, "relocations"]))
        self.assertEqual(n, len(self.blob))
        self.assertEqual(self.doc["counts"], dict(setups=36, setup_bytes=42084, fields=1548, initial_raw=36949,
                                                  callers=27, caller_bytes=15322, surveyed=50, caller_before=15058,
                                                  caller_after=15144, pending=54))


if __name__ == "__main__":
    unittest.main()
