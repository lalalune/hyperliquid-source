"""Recheck the node 115 rayon slice for_each helper candidate windows (RE-002 p12, unmatched same-extent candidates) against the captured bytes."""
from hashlib import sha256
import csv
import importlib.util
import json
import os
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
from replaced_rows import packet_rows  # noqa: E402
sys.path.insert(0, str(ROOT / "tools"))
from registry_history import renamed_row  # noqa: E402
from byte_progress import compare, load_registry

HERE = ROOT / "research/work-items/RE-002-i11389-p12-rayon-slice-helper"
ELF = ROOT / "artifacts/node/115/hl-node"
FDE = ROOT / "work/index/node-115-fde.tsv"
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
EXPECTED = {0x29F8F40: ("slice_for_each_helper", 423), 0x29FB4B0: ("slice_for_each_helper", 423)}
CONTROLS = {}


def load_build():
    spec = importlib.util.spec_from_file_location("rayon_slice_helper_build", HERE / "build.py")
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


class RayonSliceForEachHelperCandidate(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        data = ELF.read_bytes()
        cls.sha = sha256(data).hexdigest()
        cls.img = build.base.Image(data)
        cls.doc = json.loads((HERE / "windows.json").read_text())
        cls.bodies = {b["key"]: b for b in json.loads((HERE / "bodies.json").read_text())["bodies"]}
        cls.blob = (HERE / "bodies.bin").read_bytes()
        reg = load_registry(ROOT)
        # RE-002-i11389-rayon-for-each-helpers and a relocation packet replaced both rows and keep them
        rows = [w for w in reg["windows"] if w["start"] in EXPECTED]
        same = ("target", "start", "end", "target_body_sha256", "component", "dependency")
        cls.reg = {w["id"]: w for w in packet_rows(ROOT, rows, HERE.name, same)}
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
            w = renamed_row(self, next(w for w in self.reg.values() if w["target"] == "node115" and w["start"] == r["start"]), HERE.name)
            self.assertEqual((w["start"], w["end"], w["component"], w["dependency"]), (r["start"], r["end"], "exchange", "vendored-crates"))
            self.assertEqual(w["relocations"]["pointer"], ["records", i, "relocations"])
            b = self.bodies[r["probe"]]
            src = self.blob[b["offset"]:b["offset"] + b["length"]]
            target = self.img.rd(r["start"], r["end"] - r["start"])
            self.assertEqual(sha256(target).hexdigest(), w["target_body_sha256"])
            self.assertIn("unmatched same-extent candidate", w["label"])
            res = compare(src, target, r["relocations"])
            self.assertFalse(res["relocation_qualified"], r["id"])
            self.assertEqual((res["non_relocation_bytes"], res["equal_non_relocation_bytes"]), (376, 353))
            self.assertEqual(res["raw_equal_bytes"], r["comparison"]["raw_equal_bytes"])
            self.assertEqual(res["raw_equal_bytes"], 354)

    @unittest.skipUnless(FDE.is_file(), "work/index/node-115-fde.tsv not generated (tools/fde_extents.py --release 115)")
    def test_fde_extents(self):
        with open(FDE) as fh:
            fdes = {int(r["start_va"], 16): int(r["end_va"], 16) for r in csv.DictReader(fh, delimiter=chr(9)) if r["section"] == ".text"}
        for r in self.doc["records"]:
            self.assertEqual(fdes[r["start"]], r["end"])


if __name__ == "__main__":
    unittest.main()
