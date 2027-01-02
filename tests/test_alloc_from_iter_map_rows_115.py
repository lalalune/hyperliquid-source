"""Recheck the node 115 Vec<U>::from_iter map-row windows against the captured bytes."""
from hashlib import sha256
import csv
import importlib.util
import json
import os
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, load_registry
from packet_files import as_registered

HERE = ROOT / "research/work-items/RE-001-node115-alloc-from-iter-map-rows"
ELF = ROOT / "artifacts/node/115/hl-node"
FDE = ROOT / "work/index/node-115-fde.tsv"
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
EXPECTED = {0x5B2F4F0: "build", 0x5B30160: "build", 0x5B321F0: "build", 0x5B32350: "build",
            0x5B304D0: "build8", 0x5B30830: "build8", 0x5B2F290: "build2", 0x5B30F30: "build2"}


def load_build():
    spec = importlib.util.spec_from_file_location("from_iter_rows_build", HERE / "build.py")
    mod = importlib.util.module_from_spec(spec)
    argv, cwd = sys.argv, os.getcwd()
    sys.argv = sys.argv[:1]
    try:
        os.chdir(ROOT)
        spec.loader.exec_module(mod)
    finally:
        os.chdir(cwd)
        sys.argv = argv
    return mod


build = load_build()


class FromIterMapRows(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        data = ELF.read_bytes()
        cls.sha = sha256(data).hexdigest()
        cls.img = build.base.Image(data)
        cls.doc = json.loads((HERE / "windows.json").read_text(encoding='utf-8'))
        cls.bodies = {b["layout"]: b for b in json.loads((HERE / "bodies.json").read_text(encoding='utf-8'))["bodies"]}
        cls.blob = (HERE / "bodies.bin").read_bytes()
        reg = load_registry(ROOT)
        cls.reg = {w["id"]: w for w in as_registered(reg["windows"], HERE.name)}
        cls.pinned = reg["evidence_sha256"]

    def test_pins(self):
        self.assertEqual(self.sha, TARGET)
        self.assertFalse(self.doc["captured_binary_executed"])
        for name in ("windows.json", "bodies.bin"):
            path = str(HERE.relative_to(ROOT) / name)
            self.assertEqual(self.pinned[path], sha256((HERE / name).read_bytes()).hexdigest())
        for b in self.bodies.values():
            self.assertEqual(sha256(self.blob[b["offset"]:b["offset"] + b["length"]]).hexdigest(), b["body_sha256"])
            self.assertEqual(build.layout_of(b["symbol"]), b["layout"])
        self.assertEqual(sorted(self.bodies), sorted(build.LAYOUTS))

    def test_recompare_and_negative_control(self):
        self.assertEqual({r["start"]: r["layout"] for r in self.doc["records"]}, EXPECTED)
        fx = self.doc["fixed_destinations"]
        self.assertEqual(sorted(fx), sorted(build.FIXED))
        for i, r in enumerate(self.doc["records"]):
            w = self.reg[r["id"]]
            self.assertEqual((w["start"], w["end"], w["component"], w["dependency"]), (r["start"], r["end"], "foundation", "rust-alloc"))
            self.assertEqual(w["relocations"]["pointer"], ["records", i, "relocations"])
            b = self.bodies[r["layout"]]
            src = self.blob[b["offset"]:b["offset"] + b["length"]]
            target = self.img.rd(r["start"], r["end"] - r["start"])
            self.assertEqual(len(src), len(target))
            self.assertEqual(sha256(target).hexdigest(), w["target_body_sha256"])
            res = compare(src, target, r["relocations"])
            self.assertTrue(res["relocation_qualified"], r["id"])
            self.assertEqual(res["raw_equal_bytes"], r["comparison"]["raw_equal_bytes"])
            masks = {x["offset"] + k for x in r["relocations"] for k in range(4)}
            probe = next(o for o in range(len(target)) if o not in masks)
            bad = bytearray(target)
            bad[probe] ^= 0xFF
            self.assertFalse(compare(src, bytes(bad), r["relocations"])["relocation_qualified"])
            dests = [build.destination(self.img, r["start"], rel, set()) for rel in b["relocations"]]
            got = {d["role"]: d["va"] for d in dests if d["role"] in build.FIXED}
            self.assertTrue(got and all(fx[k] == v for k, v in got.items()), r["id"])

    @unittest.skipUnless(FDE.is_file(), "work/index/node-115-fde.tsv not generated (tools/fde_extents.py --release 115)")
    def test_fde_extents_and_callees(self):
        with open(FDE) as fh:
            fdes = {int(r["start_va"], 16): int(r["end_va"], 16) for r in csv.DictReader(fh, delimiter=chr(9)) if r["section"] == ".text"}
        for r in self.doc["records"]:
            self.assertEqual(fdes[r["start"]], r["end"])
            b = self.bodies[r["layout"]]
            dests = [build.destination(self.img, r["start"], rel, set(fdes)) for rel in b["relocations"]]
            self.assertTrue(all(d.get("fde_start", True) for d in dests))


if __name__ == "__main__":
    unittest.main()
