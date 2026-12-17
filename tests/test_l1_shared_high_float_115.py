"""RE-001 #3914. Verify the inclusive upper boundary and Float dispatch."""
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-l1shared-high-float"
SPEC = importlib.util.spec_from_file_location("upper_float", PACKET / "verify.py")
v = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(v)


class FloatFormatter(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.node = v.tag3.Image(v.tag3.NODE, True)
        cls.data = json.loads((PACKET / "records.json").read_bytes())

    def test_outer(self):
        shard = json.loads((ROOT / "research/byte-windows/fp-l1-shared.json").read_bytes())
        w, = [w for w in shard["windows"] if w["start"] == 0x44db400]
        self.assertEqual(w["end"], v.START+296)
        self.assertEqual(w["target_body_sha256"], self.data["target_body_sha256"])
        code = (PACKET / "body.bin").read_bytes()
        self.assertEqual(v.digest(code), self.data["source_body_sha256"])
        # Independently reproduce the original Wave 5 object, before placement.
        archive = ROOT / "research/work-items/RE-001-node115-first-party-wave5-consolidation"
        census = json.loads((archive / "census.json").read_bytes())
        row, = [r for r in census["records"] if r["start"] == v.START]
        pos = row["source_offset"]
        self.assertEqual(code, (archive / "bodies.bin").read_bytes()[pos:pos+len(code)])
        target = self.node.function(v.START, 296)
        result = v.compare(code, target, self.data["relocations"])
        self.assertEqual(result, self.data["comparison"])
        self.assertEqual(result["equal_non_relocation_bytes"], 264)
        refs = v.check(self.node, v.START, target, self.data["linked_fields"], v.OUTER,
                       v.NODE_OUTER, [x[0] for x in v.rates.PAD], False)
        self.assertEqual(refs, self.data["target_refs"])
        self.assertFalse(v.compare(code, bytes([target[0]^1])+target[1:],
                                   self.data["relocations"])["relocation_qualified"])

    def test_scalar_and_controls(self):
        for r in self.data["witnesses"].values():
            body = self.node.function(r["target"], r["comparison"]["bytes"])
            self.assertEqual(v.digest(body), r["target_sha256"])
        scalar = self.node.function(v.SCALAR, 127)
        refs = v.check(self.node, v.SCALAR, scalar, self.data["witnesses"]["scalar"]["fields"],
                       v.INNER, v.NODE_INNER, [], False)
        self.assertEqual(refs[2], 0x459b50)
        self.assertEqual(v.controls(self.node, self.data), 28)
