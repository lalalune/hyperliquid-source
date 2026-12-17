"""Recheck the node #115 Vec<T> drop-glue layout variants against the captured bytes."""
from hashlib import sha256
import csv
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, load_registry

HERE = ROOT / "research/work-items/RE-001-node115-foundation-vec-drop-variants"
ELF = ROOT / "artifacts/node/115/hl-node"
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
TEXT_VA, TEXT_OFF = 0x1419300, 0x1418300


class VecDropVariants(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.elf = ELF.read_bytes()
        cls.doc = json.loads((HERE / "windows.json").read_text())
        cls.bodies = json.loads((HERE / "bodies.json").read_text())["bodies"]
        cls.blob = (HERE / "bodies.bin").read_bytes()
        reg = load_registry(ROOT)
        cls.reg = {w["id"]: w for w in reg["windows"]}
        cls.pinned = reg["evidence_sha256"]

    def rd(self, va, n):
        return self.elf[TEXT_OFF + va - TEXT_VA:TEXT_OFF + va - TEXT_VA + n]

    def dest(self, va, r):
        p = va + r["offset"]
        v, = struct.unpack("<i", self.rd(p, 4))
        return p + v - r["addend"]

    def test_pins(self):
        self.assertEqual(sha256(self.elf).hexdigest(), TARGET)
        self.assertFalse(self.doc["captured_binary_executed"])
        for name in ("windows.json", "bodies.bin"):
            path = str(HERE.relative_to(ROOT) / name)
            self.assertEqual(self.pinned[path], sha256((HERE / name).read_bytes()).hexdigest())
        for b in self.bodies:
            body = self.blob[b["offset"]:b["offset"] + b["length"]]
            self.assertEqual(sha256(body).hexdigest(), b["body_sha256"])

    def test_recompare_destinations_and_negative_control(self):
        self.assertEqual(len(self.doc["records"]), self.doc["summary"]["windows"])
        by_layout = {(b["kind"], b["field_offset"], b["element_size"]): b for b in self.bodies}
        self.assertEqual(len(by_layout), len(self.bodies))
        canon = self.reg[self.doc["canonical"]]
        ref = next(b for b in self.bodies if b["kind"] == "vec" and b["field_offset"] == 0 and b["length"] == canon["end"] - canon["start"])
        binding = {}
        for rel in ref["relocations"]:
            if "hl_vecdrop_bin..D" not in rel["symbol"]:
                binding.setdefault(rel["symbol"], set()).add(self.dest(canon["start"], rel))
        self.assertTrue(all(len(v) == 1 for v in binding.values()))
        total = 0
        for i, r in enumerate(self.doc["records"]):
            w = self.reg[r["id"]]
            self.assertEqual((w["start"], w["end"], w["component"], w["dependency"]), (r["start"], r["end"], "foundation", "rust-core"))
            self.assertEqual(w["relocations"]["pointer"], ["records", i, "relocations"])
            b = by_layout[(r["kind"], r["field_offset"], r["element_size"])]
            src = self.blob[b["offset"]:b["offset"] + b["length"]]
            target = self.rd(r["start"], r["end"] - r["start"])
            self.assertEqual(sha256(target).hexdigest(), w["target_body_sha256"])
            res = compare(src, target, r["relocations"])
            self.assertTrue(res["relocation_qualified"], r["id"])
            self.assertEqual(res["raw_equal_bytes"], r["comparison"]["raw_equal_bytes"])
            masks = {x["offset"] + k for x in r["relocations"] for k in range(4)}
            probe = next(o for o in range(len(target)) if o not in masks)
            bad = bytearray(target); bad[probe] ^= 0xFF
            self.assertFalse(compare(src, bytes(bad), r["relocations"])["relocation_qualified"])
            drops = set()
            for rel, d in zip(r["relocations"], r["relocation_destinations"]):
                got = self.dest(r["start"], rel)
                self.assertEqual(hex(got), d["va"])
                if d["same_as_canonical"] is None:
                    drops.add(got)
                else:
                    self.assertTrue(d["same_as_canonical"])
                    self.assertEqual({got}, binding[d["symbol"]])
            self.assertEqual(len(drops), 1, r["id"])
            total += len(target)
        self.assertEqual(total, self.doc["summary"]["bytes"])

    @unittest.skipUnless((ROOT / "work/index/node-115-fde.tsv").is_file(), "make fde-index output not present")
    def test_complete_fdes_and_drop_callees(self):
        with open(ROOT / "work/index/node-115-fde.tsv") as fh:
            fde = {int(x["start_va"], 16): int(x["end_va"], 16) for x in csv.DictReader(fh, delimiter="\t")}
        for r in self.doc["records"]:
            self.assertEqual(fde.get(r["start"]), r["end"], r["id"])
            for d in r["relocation_destinations"]:
                if d["same_as_canonical"] is None:
                    self.assertIn(int(d["va"], 16), fde)


if __name__ == "__main__":
    unittest.main()
