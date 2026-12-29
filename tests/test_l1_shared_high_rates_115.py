"""RE-001 #3914. Upper tuple formatters must match the inner integer width."""
import importlib.util
import json
import runpy
from pathlib import Path
import unittest

from replaced_rows import ReplacedRows

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-l1shared-high-rates"
SPEC = importlib.util.spec_from_file_location("rate_formatters", PACKET / "verify.py")
v = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(v)


class RateFormatters(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.node = v.tag3.Image(v.tag3.NODE, True)
        cls.data = json.loads((PACKET / "records.json").read_bytes())
        cls.bodies = (PACKET / "bodies.bin").read_bytes()

    def test_registered_source_and_dispatch(self):
        shard = json.loads((ROOT / "research/byte-windows/fp-l1-shared.json").read_bytes())
        windows = {w["start"]: w for w in shard["windows"]}
        chain = ReplacedRows(ROOT, json.loads((ROOT / "research/byte-windows.json").read_bytes()))
        self.assertEqual(list(v.SITES), [x["start"] for x in self.data["records"]])
        for i, r in enumerate(self.data["records"]):
            pc = r["start"]
            size, name = v.SITES[pc]
            w = chain.pinned(windows[pc], lambda old: ROOT / old["source"]["path"] == PACKET / "bodies.bin")
            self.assertEqual(w["end"], pc+size)
            self.assertEqual(ROOT / w["source"]["path"], PACKET / "bodies.bin")
            self.assertEqual(w["source"]["offset"], r["source_offset"])
            self.assertEqual(ROOT / w["relocations"]["path"], PACKET / "records.json")
            self.assertEqual(w["relocations"]["pointer"], ["records", i, "relocations"])
            code = self.bodies[r["source_offset"]:r["source_offset"]+size]
            self.assertEqual(v.digest(code), w["source"]["body_sha256"])
            target = self.node.function(pc, size)
            result = v.compare(code, target, r["relocations"])
            self.assertEqual(result, r["comparison"])
            self.assertEqual(result["equal_non_relocation_bytes"], size-32)
            refs = v.resolve(self.node, pc, target, r["linked_fields"], name,
                             v.NUMBERS[name][0], [a for a,_,_ in v.PAD], False)
            self.assertEqual(refs, r["target_refs"])
        for endpoint in self.data["witnesses"].values():
            body = self.node.function(endpoint["target"], endpoint["comparison"]["bytes"])
            self.assertEqual(v.digest(body), endpoint["target_sha256"])

    def test_width_and_length_controls(self):
        self.assertEqual(v.controls(self.node, self.data), 76)
        control = self.data["width_control"]
        body = self.node.function(0x51f5840, 293)
        self.assertEqual(self.node.read(".rodata", 0x91fda9, 17), b"PriorityRateLimit")
        self.assertEqual(body[39:44], b"\xba\x0c\0\0\0")
        result = v.compare(bytes.fromhex(control["linked_hex"]), body, control["fields"])
        self.assertTrue(result["relocation_qualified"])
        self.assertEqual(control["rejected_size"], 421)
        with self.assertRaisesRegex(ValueError, "FDE"):
            self.node.function(0x5615840, control["rejected_size"])

    def test_rate_dispatch_and_failure_propagation(self):
        dispatch = runpy.run_path(str(PACKET / "dispatch.py"))
        for name, data in dispatch["run"]().items():
            self.assertEqual((PACKET / name).read_text(), data, name)
