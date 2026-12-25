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
WAVE = HERE.parent / "RE-001-i3906-foundation-relocations-wave3"
SHARD = "foundation-vec-drop-variants.json"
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
        cls.wave = json.loads((WAVE / "comparison.json").read_text())
        cls.placed = (WAVE / "placed.bin").read_bytes()
        reg = load_registry(ROOT)
        cls.ids = [w["id"] for w in reg["windows"] if w["id"].startswith("node115-vecdrop-variant-")]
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
        self.assertEqual(self.doc["target_sha256"], TARGET)
        self.assertEqual(self.wave["target_sha256"], TARGET)
        for file in (HERE / "windows.json", HERE / "bodies.bin", WAVE / "comparison.json", WAVE / "placed.bin"):
            self.assertEqual(self.pinned[str(file.relative_to(ROOT))], sha256(file.read_bytes()).hexdigest())
        for b in self.bodies:
            body = self.blob[b["offset"]:b["offset"] + b["length"]]
            self.assertEqual(sha256(body).hexdigest(), b["body_sha256"])

    def check_placement(self, w, index, row, original, src, target):
        evidence = str(WAVE.relative_to(ROOT) / "comparison.json")
        self.assertEqual(w["evidence"], evidence)
        for key in ("id", "component", "start", "end", "target_body_sha256"):
            self.assertEqual(row[key], w[key])
        self.assertEqual(row["length"], len(target))
        self.assertEqual(row["baseline_raw_equal_bytes"], original["comparison"]["raw_equal_bytes"])
        off = row["source_offset"]
        placed = self.placed[off:off + len(target)]
        self.assertEqual(sha256(placed).hexdigest(), row["source_body_sha256"])
        self.assertEqual(w["source"], dict(path=str(WAVE.relative_to(ROOT) / "placed.bin"),
                                           encoding="binary", offset=off, length=len(target),
                                           body_sha256=row["source_body_sha256"]))

        # Only the two per-element calls can survive wave 3. Their original
        # bytes must be intact, and every placed field must match #115.
        fields = original["relocations"]
        surviving = row["relocations"]
        if surviving:
            self.assertEqual(surviving, [fields[0], fields[2]])
            self.assertEqual(w["relocations"], dict(path=evidence, pointer=["records", index, "relocations"]))
        else:
            self.assertEqual(surviving, [])
            self.assertNotIn("relocations", w)
        self.assertEqual(row["surviving_reloc_count"], len(surviving))
        self.assertEqual(row["placed_reloc_count"], len(fields) - len(surviving))
        for rel in surviving:
            pos = rel["offset"]
            self.assertEqual(placed[pos:pos + 4], src[pos:pos + 4])
        result = compare(placed, target, surviving)
        self.assertTrue(result["relocation_qualified"], w["id"])
        self.assertEqual(result["raw_equal"], not surviving)
        self.assertEqual(result["raw_equal"], row["is_raw_equal"])
        self.assertEqual(result["raw_equal_bytes"], row["raw_equal_bytes"])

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
        self.assertEqual(len(set(self.ids)), 324)
        self.assertCountEqual(self.ids, [r["id"] for r in self.doc["records"]])
        placements = {r["id"]: (j, r) for j, r in enumerate(self.wave["records"]) if r["shard"] == SHARD}
        self.assertEqual(sum(r["shard"] == SHARD for r in self.wave["records"]), 172)
        self.assertEqual(len(placements), 172)
        self.assertEqual(sum(r["is_raw_equal"] for _, r in placements.values()), 35)
        total = 0
        for i, r in enumerate(self.doc["records"]):
            w = self.reg[r["id"]]
            self.assertEqual((w["start"], w["end"], w["component"], w["dependency"]), (r["start"], r["end"], "foundation", "rust-core"))
            self.assertEqual(w["target"], "node115")
            self.assertEqual(w["target_body_sha256"], r["target_body_sha256"])
            placement = placements.pop(r["id"], None)
            def _find_by_ev(node, ev_rel):
                cur = node
                while isinstance(cur, dict):
                    if cur.get("evidence") == ev_rel:
                        return cur
                    cur = cur.get("prior_candidate")
                return None
            evidence = str(HERE.relative_to(ROOT) / "windows.json")
            prior = _find_by_ev(w, evidence)
            self.assertIsNotNone(prior, r["id"])
            for key in ("id", "start", "end", "component", "dependency", "target", "target_body_sha256"):
                self.assertEqual(prior[key], w[key])
            self.assertEqual(prior["evidence"], evidence)
            self.assertEqual(prior["relocations"], dict(path=evidence, pointer=["records", i, "relocations"]))
            b = by_layout[(r["kind"], r["field_offset"], r["element_size"])]
            self.assertEqual(prior["source"], dict(path=str(HERE.relative_to(ROOT) / "bodies.bin"),
                                                   encoding="binary", offset=b["offset"], length=b["length"],
                                                   body_sha256=b["body_sha256"]))
            self.assertEqual((r["body"], r["source_offset"], r["source_body_sha256"]),
                             (b["symbol"], b["offset"], b["body_sha256"]))
            src = self.blob[b["offset"]:b["offset"] + b["length"]]
            target = self.rd(r["start"], r["end"] - r["start"])
            self.assertEqual(sha256(target).hexdigest(), w["target_body_sha256"])
            if placement:
                w3 = _find_by_ev(w, str(WAVE.relative_to(ROOT) / "comparison.json"))
                self.assertIsNotNone(w3, r["id"])
                self.check_placement(w3, *placement, r, src, target)
            res = compare(src, target, r["relocations"])
            self.assertTrue(res["relocation_qualified"], r["id"])
            self.assertEqual(res["raw_equal_bytes"], r["comparison"]["raw_equal_bytes"])
            masks = {x["offset"] + k for x in r["relocations"] for k in range(4)}
            probe = next(o for o in range(len(target)) if o not in masks)
            bad = bytearray(target); bad[probe] ^= 0xFF
            self.assertFalse(compare(src, bytes(bad), r["relocations"])["relocation_qualified"])
            drops = set()
            self.assertEqual(len(r["relocations"]), 6)
            fields = zip(r["relocations"], r["relocation_destinations"], b["relocations"], strict=True)
            for j, (rel, d, compiled) in enumerate(fields):
                self.assertEqual(d["offset"], rel["offset"])
                self.assertEqual(dict(rel, symbol=d["symbol"]), compiled)
                self.assertEqual(d["same_as_canonical"] is None, j in (0, 2))
                got = self.dest(r["start"], rel)
                self.assertEqual(hex(got), d["va"])
                if d["same_as_canonical"] is None:
                    drops.add(got)
                else:
                    self.assertTrue(d["same_as_canonical"])
                    self.assertEqual({got}, binding[d["symbol"]])
            self.assertEqual(len(drops), 1, r["id"])
            total += len(target)
        self.assertFalse(placements)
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
