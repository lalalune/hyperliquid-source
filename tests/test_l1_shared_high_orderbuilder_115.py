"""RE-001 #3914. Verify the OrderBuilderInfo callback destinations."""
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-l1shared-high-orderbuilder"
SPEC = importlib.util.spec_from_file_location("upper_orderbuilder", PACKET / "verify.py")
v = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(v)


class OrderBuilderInfoFormatter(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.node = v.tag3.Image(v.tag3.NODE, True)
        cls.data = json.loads((PACKET / "records.json").read_bytes())

    def test_outer(self):
        shard = json.loads((ROOT / "research/byte-windows/fp-l1-shared.json").read_bytes())
        w, = [w for w in shard["windows"] if w["start"] == 0x5940be0]
        self.assertEqual(w["end"], v.START+253)
        self.assertEqual(w["target_body_sha256"], self.data["target_body_sha256"])
        code = (PACKET / "body.bin").read_bytes()
        self.assertEqual(v.digest(code), self.data["source_body_sha256"])
        # Independently reproduce the original Wave 5 object, before placement.
        archive = ROOT / "research/work-items/RE-001-node115-first-party-wave5-consolidation"
        census = json.loads((archive / "census.json").read_bytes())
        row, = [r for r in census["records"] if r["start"] == v.START]
        pos = row["source_offset"]
        self.assertEqual(code, (archive / "bodies.bin").read_bytes()[pos:pos+len(code)])
        target = self.node.function(v.START, 253)
        result = v.compare(code, target, self.data["relocations"])
        self.assertEqual(result, self.data["comparison"])
        self.assertEqual(result["equal_non_relocation_bytes"], 213)
        self.assertEqual(v.inspect(self.node, self.data, False), self.data["target_refs"])
        self.assertFalse(v.compare(code, bytes([target[0]^1])+target[1:],
                                   self.data["relocations"])["relocation_qualified"])

    def test_endpoints(self):
        for key, r in self.data["witnesses"].items():
            va, size, _ = v.METHODS[key]
            self.assertEqual(va, r["target"])
            self.assertEqual(v.digest(self.node.function(va, size)), r["target_sha256"])
        self.assertEqual(self.data["target_refs"]["item"]["hex"][2::2], [0x459170]*20)
        self.assertEqual(v.controls(self.node, self.data), 34)

    def test_vector_dispatch(self):
        outer = self.data["target_refs"]["order"]
        self.assertEqual(self.node.relative[outer[7]+24], v.VECTOR)
        self.assertEqual(self.node.ends[v.VECTOR]-v.VECTOR, 205)
        vector = self.data["target_refs"]["vector"]
        self.assertEqual(self.node.relative[vector[1]+24], 0x5941770)
        self.assertEqual(self.node.relative[vector[2]], 0x167e150)
        previous = json.loads((v.sub.HERE / "records.json").read_bytes())["rejected_order"]
        self.assertTrue(previous["comparison"]["relocation_qualified"])
        self.assertEqual(previous["sizes"], [514, 205])
