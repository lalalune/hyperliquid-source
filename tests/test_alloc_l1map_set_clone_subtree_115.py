"""Recheck the node 115 rust-alloc L1Map set clone_subtree windows against the captured bytes."""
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

HERE = ROOT / "research/work-items/RE-001-node115-alloc-l1map-set-clone-subtree"
ELF = ROOT / "artifacts/node/115/hl-node"
FDE = ROOT / "work/index/node-115-fde.tsv"
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
EXPECTED = {0x521F930: ("clone_subtree_p2", 1125), 0x52273C0: ("clone_subtree_p2", 1125), 0x522D510: ("clone_subtree_p2", 1125),
            0x5236AA0: ("clone_subtree_p2", 1125), 0x521E020: ("clone_subtree_v40", 1522), 0x521E620: ("clone_subtree_v40", 1522),
            0x5210640: ("clone_subtree_v72", 1771), 0x5230E20: ("clone_subtree_v72", 1771),
            0x5227DB0: ("clone_subtree_vb", 1674), 0x5213F40: ("clone_subtree_a20_v40", 1674),
            0x521BDC0: ("clone_subtree_a32_v72", 1961), 0x5220460: ("clone_subtree_a32_w8", 1958), 0x5223AE0: ("clone_subtree_a64_w8b", 2083),
            0x52346E0: ("clone_subtree_epoch", 1625),
            0x5228440: ("clone_subtree_a20_r1", 1445), 0x5235990: ("clone_subtree_a32_pw", 1486), 0x5232E10: ("clone_subtree_a20_vt", 1336),
            0x5220C10: ("clone_subtree_k12_vecw4", 1624)}
CONTROLS = {}
INNER = {0x521E020: 0x522D510, 0x521E620: 0x521F930, 0x5213F40: 0x52273C0}
INNER_REGISTERED = {0x5210640: 0x522AFE0, 0x5230E20: 0x522AFE0, 0x5227DB0: 0x523B5B0, 0x521BDC0: 0x521A4F0,
                    0x5220460: 0x5226870, 0x5223AE0: 0x5225E10, 0x52346E0: 0x523C910, 0x5228440: 0x521B4D0}


def load_build():
    spec = importlib.util.spec_from_file_location("alloc_set_clone_subtree_build", HERE / "build.py")
    mod = importlib.util.module_from_spec(spec)
    argv, sys.argv = sys.argv, sys.argv[:1]
    cwd = os.getcwd()
    try:
        os.chdir(ROOT)
        spec.loader.exec_module(mod)
    finally:
        os.chdir(cwd)
        sys.argv = argv
    return mod


build = load_build()


class AllocL1mapSetCloneSubtree(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        data = ELF.read_bytes()
        cls.sha = sha256(data).hexdigest()
        cls.img = build.base.Image(data)
        cls.doc = json.loads((HERE / "windows.json").read_text(encoding='utf-8'))
        cls.bodies = {b["key"]: b for b in json.loads((HERE / "bodies.json").read_text(encoding='utf-8'))["bodies"]}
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
        self.assertEqual(sorted(self.bodies), sorted(p["key"] for p in build.PROBES))
        for b in self.bodies.values():
            self.assertEqual(sha256(self.blob[b["offset"]:b["offset"] + b["length"]]).hexdigest(), b["body_sha256"])
            p = next(p for p in build.PROBES if p["key"] == b["key"])
            self.assertTrue(all(t in b["symbol"] for t in p["tokens"]))

    def test_recompare_and_negative_control(self):
        self.assertEqual({r["start"]: (r["probe"], r["end"] - r["start"]) for r in self.doc["records"]}, EXPECTED)
        self.assertEqual({r["start"]: r["probe"] for r in self.doc["already_registered_controls"]}, CONTROLS)
        for r in self.doc["already_registered_controls"]:
            self.assertIsNone(r["id"])
            self.assertTrue(r["registered_by"])
        for i, r in enumerate(self.doc["records"]):
            w = self.reg[r["id"]]
            self.assertEqual((w["start"], w["end"], w["component"], w["dependency"]), (r["start"], r["end"], "foundation", "rust-alloc"))
            self.assertEqual(w["relocations"]["pointer"], ["records", i, "relocations"])
            b = self.bodies[r["probe"]]
            src = self.blob[b["offset"]:b["offset"] + b["length"]]
            target = self.img.rd(r["start"], r["end"] - r["start"])
            self.assertEqual(sha256(target).hexdigest(), w["target_body_sha256"])
            res = compare(src, target, r["relocations"])
            self.assertTrue(res["relocation_qualified"], r["id"])
            self.assertEqual(res["raw_equal_bytes"], r["comparison"]["raw_equal_bytes"])
            masks = {x["offset"] + k for x in r["relocations"] for k in range(x["width"])}
            probe = next(o for o in range(len(target)) if o not in masks)
            bad = bytearray(target)
            bad[probe] ^= 0xFF
            self.assertFalse(compare(src, bytes(bad), r["relocations"])["relocation_qualified"])

    def test_inner_clone_subtree_binding(self):
        recs = {r["start"]: r for r in self.doc["records"]}
        for outer, inner in INNER.items():
            vas = {int(d["va"], 16) for d in recs[outer]["relocation_destinations"] if d["kind"] == 4 and d["va"]}
            self.assertIn(inner, vas)
            self.assertIn(inner, recs)
        for outer, inner in INNER_REGISTERED.items():
            vas = {int(d["va"], 16) for d in recs[outer]["relocation_destinations"] if d["kind"] == 4 and d["va"]}
            self.assertIn(inner, vas)

    @unittest.skipUnless(FDE.is_file(), "work/index/node-115-fde.tsv not generated (tools/fde_extents.py --release 115)")
    def test_fde_extents(self):
        with open(FDE) as fh:
            fdes = {int(r["start_va"], 16): int(r["end_va"], 16) for r in csv.DictReader(fh, delimiter=chr(9)) if r["section"] == ".text"}
        for r in self.doc["records"]:
            self.assertEqual(fdes[r["start"]], r["end"])


if __name__ == "__main__":
    unittest.main()
