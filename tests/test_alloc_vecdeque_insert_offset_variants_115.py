"""Recheck the node 115 VecDeque<T>::insert_mut field-drop-offset variants against the captured bytes."""
from hashlib import sha256
import csv
import importlib.util
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, load_registry
sys.path.insert(0, str(Path(__file__).resolve().parent))  # tests/, for replaced_rows
from replaced_rows import DEPENDENCY_WAVES, unfilled  # noqa: E402

HERE = ROOT / "research/work-items/RE-001-node115-alloc-vecdeque-insert-offset-variants"
ELF = ROOT / "artifacts/node/115/hl-node"
FDE = ROOT / "work/index/node-115-fde.tsv"
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
EXPECTED = {0x57ED390: (0xC8, 0x18)}
CONTROLS = {0x57E9CE0: (0x268, 8), 0x57EBC00: (0x268, 8), 0x57ECA70: (0x268, 8)}


def load_build():
    spec = importlib.util.spec_from_file_location("vdinsert_offset_build", HERE / "build.py")
    mod = importlib.util.module_from_spec(spec)
    argv, sys.argv = sys.argv, sys.argv[:1]
    try:
        import os
        cwd = os.getcwd()
        os.chdir(ROOT)
        spec.loader.exec_module(mod)
    finally:
        os.chdir(cwd)
        sys.argv = argv
    return mod


build = load_build()


class VecDequeInsertOffsetVariants(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        data = ELF.read_bytes()
        cls.sha = sha256(data).hexdigest()
        cls.img = build.base.Image(data)
        cls.doc = json.loads((HERE / "windows.json").read_text(encoding='utf-8'))
        cls.bodies = json.loads((HERE / "bodies.json").read_text(encoding='utf-8'))["bodies"]
        cls.blob = (HERE / "bodies.bin").read_bytes()
        reg = load_registry(ROOT)
        cls.reg = {w["id"]: w for w in reg["windows"]}
        cls.pinned = reg["evidence_sha256"]

    def test_pins(self):
        self.assertEqual(self.sha, TARGET)
        self.assertFalse(self.doc["captured_binary_executed"])
        for name in ("windows.json", "bodies.bin"):
            path = str(HERE.relative_to(ROOT) / name)
            self.assertEqual(self.pinned[path], sha256((HERE / name).read_bytes()).hexdigest())
        for b in self.bodies:
            self.assertEqual(sha256(self.blob[b["offset"]:b["offset"] + b["length"]]).hexdigest(), b["body_sha256"])
            self.assertEqual(build.immediates(self.blob[b["offset"]:b["offset"] + b["length"]])[:2], (b["element_size"], b["drop_offset"]))
        self.assertEqual(sorted((b["element_size"], b["drop_offset"]) for b in self.bodies), sorted(build.LAYOUTS))

    def test_fixed_destinations(self):
        fx = self.doc["fixed_destinations"]
        self.assertEqual(fx["message"], "index out of bounds")
        self.assertEqual((fx["location"]["line"], fx["location"]["column"]), (2431, 9))
        self.assertTrue(fx["location"]["file"].endswith("library/alloc/src/collections/vec_deque/mod.rs"))

    def test_recompare_and_negative_control(self):
        by_layout = {(b["element_size"], b["drop_offset"]): b for b in self.bodies}
        self.assertEqual({r["start"]: (r["element_size"], r["drop_offset"]) for r in self.doc["records"]}, EXPECTED)
        ctl = self.doc["already_registered_controls"]
        self.assertEqual({r["start"]: (r["element_size"], r["drop_offset"]) for r in ctl}, CONTROLS)
        for r in ctl:
            self.assertIsNone(r["id"])
            self.assertEqual(r["registered_by"], ["node115-l1map616-driftsort-%x" % r["start"]])
            self.assertIn(r["registered_by"][0], self.reg)
        for i, r in enumerate(self.doc["records"]):
            w = unfilled(self.reg[r["id"]], DEPENDENCY_WAVES)  # the row this packet registered, before the dependency fill
            self.assertEqual((w["start"], w["end"], w["component"], w["dependency"]), (r["start"], r["end"], "foundation", "rust-alloc"))
            self.assertEqual(w["relocations"]["pointer"], ["records", i, "relocations"])
            b = by_layout[(r["element_size"], r["drop_offset"])]
            src = self.blob[b["offset"]:b["offset"] + b["length"]]
            target = self.img.rd(r["start"], r["end"] - r["start"])
            self.assertEqual(sha256(target).hexdigest(), w["target_body_sha256"])
            self.assertEqual(build.immediates(target)[:2], (r["element_size"], r["drop_offset"]))
            res = compare(src, target, r["relocations"])
            self.assertTrue(res["relocation_qualified"], r["id"])
            self.assertEqual(res["raw_equal_bytes"], r["comparison"]["raw_equal_bytes"])
            masks = {x["offset"] + k for x in r["relocations"] for k in range(4)}
            probe = next(o for o in range(len(target)) if o not in masks)
            bad = bytearray(target)
            bad[probe] ^= 0xFF
            self.assertFalse(compare(src, bytes(bad), r["relocations"])["relocation_qualified"])
            other = next(v for k, v in by_layout.items() if k != (r["element_size"], r["drop_offset"]))
            self.assertFalse(compare(self.blob[other["offset"]:other["offset"] + other["length"]], target, r["relocations"])["relocation_qualified"])

    @unittest.skipUnless(FDE.is_file(), "work/index/node-115-fde.tsv not generated (tools/fde_extents.py --release 115)")
    def test_fde_extents_and_destinations(self):
        with open(FDE) as fh:
            fdes = {int(r["start_va"], 16): int(r["end_va"], 16) for r in csv.DictReader(fh, delimiter=chr(9)) if r["section"] == ".text"}
        fx = self.doc["fixed_destinations"]
        by_layout = {(b["element_size"], b["drop_offset"]): b for b in self.bodies}
        for r in self.doc["records"]:
            self.assertEqual(fdes[r["start"]], r["end"])
            b = by_layout[(r["element_size"], r["drop_offset"])]
            self.assertEqual(build.base.fixed(self.img, r["start"], b["relocations"], set(fdes)), fx)
            dests = [build.base.resolve(self.img, r["start"], rel, set(fdes)) for rel in b["relocations"]]
            self.assertTrue(all(d.get("fde_start", True) for d in dests))
            self.assertEqual(len({d["va"] for d in dests if d["role"] == "wrap_copy"}), 1)


if __name__ == "__main__":
    unittest.main()
