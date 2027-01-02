"""Recheck the node 115 Arc<T>::drop_slow payload windows against the captured bytes."""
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
sys.path.insert(0, str(Path(__file__).resolve().parent))  # tests/, for replaced_rows
from replaced_rows import DEPENDENCY_WAVES, unfilled  # noqa: E402

HERE = ROOT / "research/work-items/RE-001-node115-alloc-arc-drop-slow-payloads"
ELF = ROOT / "artifacts/node/115/hl-node"
FDE = ROOT / "work/index/node-115-fde.tsv"
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CONTROLS = {0x5A8E750: "X200"}
EXPECTED = dict([(0x5A8E530, "B40"), (0x5A8EA90, "E78"), (0x5A8C320, "L1Map"), (0x5A8F070, "F28"), (0x5A8EEF0, "C70"), (0x5A8EB50, "Nine")])


def load_build():
    spec = importlib.util.spec_from_file_location("arc_drop_slow_build", HERE / "build.py")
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


class ArcDropSlowPayloads(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        data = ELF.read_bytes()
        cls.sha = sha256(data).hexdigest()
        cls.img = build.base.Image(data)
        cls.doc = json.loads((HERE / "windows.json").read_text(encoding='utf-8'))
        cls.bodies = {b["layout"]: b for b in json.loads((HERE / "bodies.json").read_text(encoding='utf-8'))["bodies"]}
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
        for b in self.bodies.values():
            self.assertEqual(sha256(self.blob[b["offset"]:b["offset"] + b["length"]]).hexdigest(), b["body_sha256"])
            self.assertEqual(build.layout_of(b["symbol"]), b["layout"])
        self.assertEqual(sorted(self.bodies), sorted(build.LAYOUTS))

    def test_recompare_and_negative_control(self):
        self.assertEqual({r["start"]: r["layout"] for r in self.doc["records"]}, EXPECTED)
        self.assertEqual({r["start"]: r["layout"] for r in self.doc["already_registered_controls"]}, CONTROLS)
        fx = self.doc["fixed_destinations"]
        self.assertEqual(sorted(fx), sorted(build.FIXED))
        for i, r in enumerate(self.doc["records"]):
            w = unfilled(self.reg[r["id"]], DEPENDENCY_WAVES)  # the row this packet registered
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
