"""RE-012 #3927. No native execution, network or signed inputs."""
import copy
from hashlib import sha256
import json
from pathlib import Path
import runpy
import unittest

ROOT = Path(__file__).resolve().parents[1]
P = ROOT / "research/work-items/RE-012-i3927-map-quorum-placement"
V = runpy.run_path(str(P / "verify.py"))


class MapQuorumPlacement(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = V["U"].load_target()
        cls.saved = json.loads((P / "records.json").read_bytes())
        cls.item = cls.saved["compiler"]

    def test_complete_placement_and_callers(self):
        V["context"](self.image)
        self.assertEqual(self.saved["target_sha256"], V["U"].SHA256)
        self.assertEqual(self.saved["callers"], {hex(k): hex(v) for k, v in V["CALLERS"].items()})
        for path, digest in self.saved["sources"].items():
            self.assertEqual(sha256((ROOT / path).read_bytes()).hexdigest(), digest)
        body, row = V["place"](self.image, self.item)
        self.assertEqual([row], self.saved["records"])
        self.assertEqual((len(body), row["fixed_equal"], len(row["raw_differences"])), (1380, 1288, 79))
        self.assertEqual(body, (P / "placed.bin").read_bytes())
        self.assertEqual(V["windows"](self.saved), json.loads(V["SHARD"].read_bytes()))

    def test_every_displacement_and_distinct_destructors(self):
        for i in range(23):
            item = copy.deepcopy(self.item)
            item["fields"][i]["addend"] += 1
            with self.assertRaisesRegex(ValueError, "binding"):
                V["place"](self.image, item)
        item = copy.deepcopy(self.item)
        fields = {f["offset"]: f for f in item["fields"]}
        fields[0x545]["symbol"] = fields[0x552]["symbol"]
        with self.assertRaisesRegex(ValueError, "binding"):
            V["place"](self.image, item)

    def test_threshold_tags_and_unwind(self):
        for offset, before in ((0x182+2, 0x3d), (0x2ea+2, 0x44), (0x2da, 0x73), (0x356+2, 0x3d)):
            code = bytearray.fromhex(self.item["body"])
            self.assertEqual(code[offset], before)
            code[offset] ^= 1
            with self.assertRaisesRegex(ValueError, "placed bytes"):
                V["place"](self.image, dict(self.item, body=code.hex()))
        item = copy.deepcopy(self.item)
        item["unwind"]["lsda"] += "00"
        for wrong in (item, self.saved["plain"]):
            with self.assertRaisesRegex(ValueError, "function or unwind"):
                V["place"](self.image, wrong)
        with self.assertRaisesRegex(ValueError, "optimized map check"):
            V["C"]["schedule"]("")
