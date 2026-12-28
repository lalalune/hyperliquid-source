"""#115 node runtime request builder. No external call or key material."""
import copy
from hashlib import sha256
import json
from pathlib import Path
import runpy
import unittest

ROOT = Path(__file__).resolve().parents[1]
P = ROOT / "research/work-items/RE-012-i3927-request-builder"
V = runpy.run_path(str(P / "verify.py"))


class RequestBuilder(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = V["U"].load_target()
        cls.saved = json.loads((P / "records.json").read_bytes())
        cls.row, = cls.saved["records"]
        cls.item = dict(body=cls.row["raw"], name=cls.row["model"], unwind=cls.row["unwind"],
                        fields=[{k: v for k, v in field.items() if k != "address"} for field in cls.row["fields"]])

    def test_all_calls_and_placed_bytes(self):
        self.assertEqual(self.saved["target_sha256"], V["U"].SHA256)
        self.assertEqual(hex(V["context"](self.image)), self.saved["resume_slot"])
        self.assertEqual(self.saved["callers"], {hex(k): list(map(hex, s)) for k, s in V["CALLS"].items()})
        for file, digest in self.saved["sources"].items():
            self.assertEqual(sha256((ROOT / file).read_bytes()).hexdigest(), digest)
        code, row = V["place"](self.image, self.item)
        self.assertEqual(row, self.row)
        self.assertEqual(code, (P / "placed.bin").read_bytes())
        self.assertEqual(V["windows"](self.saved), json.loads(V["SHARD"].read_bytes()))
        self.assertEqual((len(code), row["fixed_equal"]), (636, 588))

    def test_plain_build_and_unknown_ir(self):
        with self.assertRaises(ValueError):
            V["place"](self.image, self.saved["plain"])
        with self.assertRaises(ValueError):
            V["C"]["lower"]("")

    def test_every_field_and_call_identity(self):
        for i in range(12):
            item = copy.deepcopy(self.item)
            item["fields"][i]["addend"] += 1
            with self.assertRaisesRegex(ValueError, "displacement"):
                V["place"](self.image, item)
        item = copy.deepcopy(self.item)
        item["fields"][1]["symbol"] = "opaque"
        with self.assertRaisesRegex(ValueError, "helper role"):
            V["place"](self.image, item)

    def test_expiry_and_unwind(self):
        item = copy.deepcopy(self.item)
        changed = bytearray.fromhex(item["body"])
        self.assertEqual(changed[0x13b:0x13f], (30000).to_bytes(4, "little"))
        changed[0x13b] ^= 1
        item["body"] = changed.hex()
        with self.assertRaisesRegex(ValueError, "builder bytes"):
            V["place"](self.image, item)
        for component in ("lsda", "cfa"):
            item = copy.deepcopy(self.item)
            item["unwind"][component] += "00"
            with self.assertRaisesRegex(ValueError, "builder frame"):
                V["place"](self.image, item)
