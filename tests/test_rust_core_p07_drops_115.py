"""Recheck the node 115 drop-glue windows of RE-002-i3929-rust-core-p07-drops against the captured bytes."""
from hashlib import sha256
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / "research/work-items/RE-002-i3929-rust-core-p07-drops"
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, load_registry
from elf_index import sections
from fde_extents import fde_extents

ELF = ROOT / "artifacts/node/115/hl-node"
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
PREFIX = "node115-p07drop-"


class P07Drops(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = ELF.read_bytes()
        cls.secs = [s for s in sections(cls.data) if s["address"] and s["type"] != 8]
        cls.doc = json.loads((HERE / "windows.json").read_text())
        cls.bodies = {b["symbol"]: b for b in json.loads((HERE / "bodies.json").read_text())["bodies"]}
        cls.blob = (HERE / "bodies.bin").read_bytes()
        reg = load_registry(ROOT)
        cls.reg = {w["id"]: w for w in reg["windows"]}
        cls.pinned = reg["evidence_sha256"]
        cls.fdes = {f["start"]: f["end"] for f in fde_extents(cls.data)[1] if f["section"] == ".text"}
        rela = [s for s in sections(cls.data) if s["name"] == ".rela.dyn"][0]
        cls.relative = {}
        for p in range(rela["offset"], rela["offset"] + rela["size"], 24):
            va, info, addend = struct.unpack_from("<QQq", cls.data, p)
            if info & 0xffffffff == 8:
                cls.relative[va] = addend

    def rd(self, va, n):
        for s in self.secs:
            if s["address"] <= va and va + n <= s["address"] + s["size"]:
                o = s["offset"] + va - s["address"]
                return self.data[o:o + n]
        raise KeyError(hex(va))

    def test_pins(self):
        self.assertEqual(sha256(self.data).hexdigest(), TARGET)
        self.assertFalse(self.doc["captured_binary_executed"])
        rel = str(HERE.relative_to(ROOT))
        for name in ("windows.json", "bodies.bin"):
            self.assertEqual(self.pinned[rel + "/" + name], sha256((HERE / name).read_bytes()).hexdigest())
        for b in self.bodies.values():
            self.assertEqual(sha256(self.blob[b["offset"]:b["offset"] + b["length"]]).hexdigest(), b["body_sha256"])
        recs = self.doc["records"]
        self.assertEqual(len(recs), self.doc["summary"]["windows"])
        self.assertEqual(sum(r["end"] - r["start"] for r in recs), self.doc["summary"]["bytes"])

    def test_windows_compare_with_destinations_and_controls(self):
        for i, r in enumerate(self.doc["records"]):
            w = self.reg[r["id"]]
            self.assertEqual((w["start"], w["end"], w["component"], w.get("dependency")), (r["start"], r["end"], r["component"], r["dependency"]))
            target = self.rd(r["start"], r["end"] - r["start"])
            self.assertEqual(sha256(target).hexdigest(), w["target_body_sha256"])
            orig = (
                w["prior_candidate"]
                if "prior_candidate" in w and w.get("evidence", "").startswith("research/work-items/RE-001-i3906-foundation-relocations-wave")
                else w
            )
            if r["dependency"]:
                self.assertTrue("stand-in" in orig["label"] or "real type" in orig["label"], orig["label"])
            self.assertEqual(orig["label"], r["label"] + " (0x%x)" % r["start"])
            self.assertEqual(orig["relocations"]["pointer"], ["records", i, "relocations"])
            self.assertEqual(self.fdes[r["start"]], r["end"])
            b = self.bodies[r["body"]]
            src = self.blob[b["offset"]:b["offset"] + b["length"]]
            self.assertEqual(sha256(src).hexdigest(), orig["source"]["body_sha256"])
            self.assertEqual(sha256(target).hexdigest(), orig["target_body_sha256"])
            res = compare(src, target, r["relocations"])
            self.assertTrue(res["relocation_qualified"], r["id"])
            self.assertEqual(res["raw_equal_bytes"], r["comparison"]["raw_equal_bytes"])
            masks = {x["offset"] + k for x in r["relocations"] for k in range(4)}
            free = [o for o in range(len(target)) if o not in masks]
            for probe in (free[0], free[len(free) // 2], free[-1]):
                bad = bytearray(target)
                bad[probe] ^= 0x01
                self.assertFalse(compare(src, bytes(bad), r["relocations"])["relocation_qualified"])
            self.assertFalse(compare(src, self.rd(r["start"] + 1, r["end"] - r["start"]), r["relocations"])["relocation_qualified"])
            by_off = {d["offset"]: d for d in r["relocation_destinations"]}
            self.assertEqual(sorted(by_off), sorted(x["offset"] for x in r["relocations"]))
            for x in r["relocations"]:
                dest = r["start"] + x["offset"] - x["addend"] + struct.unpack_from("<i", target, x["offset"])[0]
                d = by_off[x["offset"]]
                self.assertEqual(int(d["field_target"], 16), dest)
                self.assertEqual(d["fde_start"], dest in self.fdes)
                if "got_target" in d:
                    self.assertEqual(self.relative.get(dest), int(d["got_target"], 16))
                if d["relmatch"] == "differs":
                    callee = dest if d["fde_start"] else self.relative.get(dest)
                    self.assertTrue(callee in self.fdes and any(c in d["detail"] for c in r["stand_in_callees"]), (r["id"], x["offset"]))
                if x["kind"] == 4:
                    self.assertTrue(d["fde_start"] or (d["symbol"], dest) == ("_Unwind_Resume", 0x63F0A50), (r["id"], x["offset"]))

    def test_no_overlap(self):
        mine = sorted((w["start"], w["end"]) for w in self.reg.values() if w["id"].startswith(PREFIX))
        self.assertEqual(len(mine), len(self.doc["records"]))
        others = [(w["start"], w["end"], w["id"]) for w in self.reg.values() if w["target"] == "node115" and not w["id"].startswith(PREFIX)]
        for a, b in mine:
            self.assertFalse([i for s, e, i in others if s < b and a < e])


if __name__ == "__main__":
    unittest.main()
