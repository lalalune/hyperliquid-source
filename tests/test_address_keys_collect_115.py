"""Recheck the node 115 Vec<[u8; 20]>::from_iter address-collect windows (0x5ba1dd0, 0x5b885c0) against the captured bytes."""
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

HERE = ROOT / "research/work-items/RE-001-node115-alloc-address-keys-collect"
ELF = ROOT / "artifacts/node/115/hl-node"
FDE = ROOT / "work/index/node-115-fde.tsv"
TARGET = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
EXPECTED = {0x5BA1DD0: ("map_keys", 1122), 0x5B885C0: ("set_addresses", 641)}
COMPONENT = {"map_keys": "foundation", "set_addresses": "exchange"}
CONTROLS = {}
CALLEES = {"map_keys": {0x51DCBD0, 0x5963A10, 0x5B19E30}, "set_addresses": {0x51E2F00, 0x5963A10}}
# Every direct call except _Unwind_Resume lands on a registered window.
UNREGISTERED = set()


def load_build():
    spec = importlib.util.spec_from_file_location("address_keys_collect_build", HERE / "build.py")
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


class AddressKeysCollect(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        data = ELF.read_bytes()
        cls.sha = sha256(data).hexdigest()
        cls.img = build.base.Image(data)
        cls.doc = json.loads((HERE / "windows.json").read_text(encoding='utf-8'))
        cls.bodies = {b["key"]: b for b in json.loads((HERE / "bodies.json").read_text(encoding='utf-8'))["bodies"]}
        cls.blob = (HERE / "bodies.bin").read_bytes()
        reg = load_registry(ROOT)
        # The rows as this packet registered them, under any rust-alloc relocation fill wave.
        cls.reg = {w["id"]: unfilled(w, DEPENDENCY_WAVES) for w in reg["windows"]}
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
            self.assertEqual((w["start"], w["end"], w["component"], w.get("dependency")), (r["start"], r["end"], COMPONENT[r["probe"]], "rust-alloc"))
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

    def test_callee_binding(self):
        for r in self.doc["records"]:
            dests = [d for d in r["relocation_destinations"] if d["kind"] == 4 and d["va"] and d["symbol"] != "_Unwind_Resume"]
            vas = {int(d["va"], 16) for d in dests}
            self.assertEqual(CALLEES[r["probe"]], vas)
            for d in dests:
                self.assertTrue(d["fde_start"], d)
                self.assertEqual(bool(d["registered_window_at_destination"]), int(d["va"], 16) not in UNREGISTERED, d)
            seen = {}
            for d in r["relocation_destinations"]:
                self.assertEqual(seen.setdefault(d["symbol"], d["va"]), d["va"], d["symbol"])

    @unittest.skipUnless(FDE.is_file(), "work/index/node-115-fde.tsv not generated (tools/fde_extents.py --release 115)")
    def test_fde_extents(self):
        with open(FDE) as fh:
            fdes = {int(r["start_va"], 16): int(r["end_va"], 16) for r in csv.DictReader(fh, delimiter=chr(9)) if r["section"] == ".text"}
        for r in self.doc["records"]:
            self.assertEqual(fdes[r["start"]], r["end"])


if __name__ == "__main__":
    unittest.main()
