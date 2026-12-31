"""RE-012 #3927 – borrowed exclusion set collector of node #115."""
import copy
from hashlib import sha256
import json
from pathlib import Path
import runpy
import unittest

ROOT = Path(__file__).resolve().parents[1]
P = ROOT / "research/work-items/RE-012-i3927-exclusion-collect"
V = runpy.run_path(str(P / "verify.py"))


def function(row):
    return dict(body=bytes.fromhex(row["body"]), rel=copy.deepcopy(row["fields"]),
                cfi=bytes.fromhex(row["cfi"]), lsda=bytes.fromhex(row["lsda"]),
                augmentation=row["augmentation"])


class PeerExclusions(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = json.loads((P / "records.json").read_bytes())
        cls.node = V["V"]["Node"]()
        cls.row, = cls.doc["records"]

    def test_caller_and_dependency(self):
        self.assertEqual(V["V"]["SHA"], self.doc["target_sha256"])
        self.assertEqual(V["caller"](self.node), "0x5b2af21")
        for path, digest in self.doc["sources"].items():
            self.assertEqual(sha256((ROOT / path).read_bytes()).hexdigest(), digest)
        self.assertEqual(V["window"](self.row), json.loads(V["SHARD"].read_bytes()))
        self.assertEqual(self.row["dependency"], "rust-alloc")
        for key, length in (("plain", 1004), ("local_sort", 228)):
            self.assertEqual(len(function(self.doc[key])["body"]), length)

    def test_replay_both_fdes(self):
        for row, addr, length, count in ((self.row, V["ENTRY"], 994, 14),
                                         (self.doc["sort"], V["INSERT"], 209, 1)):
            self.assertEqual(V["check"](self.node, row["symbol"], function(row), addr == V["INSERT"]), row)
            self.assertEqual(V["place"](row, addr), self.node.read(addr, length))
            self.assertEqual(len(row["fields"]), count)
        self.assertEqual(V["place"](self.row, V["ENTRY"]), (P / "placed.bin").read_bytes())
        self.assertEqual(self.row["raw_equal"], 939)

    def test_paired_cases(self):
        image = V["X"].load_image()
        for start in (V["ENTRY"], V["MODEL"]):
            result = V["replay"](image, start, V["place"](self.row, start))
            self.assertEqual(json.loads(json.dumps(result, sort_keys=True)), self.doc["replay"])
            self.assertEqual(len(result["traces"]), 53)
            self.assertEqual(len(result["visited"]), 179)

    def test_changed_object_unwind_and_bindings(self):
        def reject(f):
            with self.assertRaises(SystemExit):
                V["check"](self.node, self.row["symbol"], f)

        for key in ("cfi", "lsda", "body"):
            f = function(self.row)
            f[key] = bytes([f[key][0] ^ 1]) + f[key][1:]
            reject(f)
        for i, item in enumerate(self.row["fields"]):
            f = function(self.row)
            if item["kind"] == 2:
                f["rel"][i]["object"]["line"] += 1
            else:
                f["rel"][i]["symbol"] = "wrong_symbol"
            reject(f)
            row = copy.deepcopy(self.row)
            row["fields"][i]["addend"] += 1
            with self.assertRaises(SystemExit):
                V["place"](row, V["ENTRY"])

    def test_sort_cutoff_control(self):
        start = V["MODEL"]
        code = bytearray(V["place"](self.row, start))
        self.assertEqual(code[0x347], 21)
        code[0x347] = 20
        with self.assertRaisesRegex(SystemExit, "sort path"):
            V["replay"](V["X"].load_image(), start, code)
