"""Offline checks for the #115 runtime lazy cells and descriptors."""
import json
from pathlib import Path
import struct
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-012-i3927-runtime-lazy-data"


class RuntimeLazyData(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = json.loads((PACKET / "records.json").read_bytes())
        cls.objects = {r["name"]: r for r in cls.doc["objects"]}

    def test_rebuild(self):
        p = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py")], cwd=ROOT,
                           text=True, capture_output=True)
        self.assertEqual(p.returncode, 0, p.stderr + p.stdout)
        self.assertIn("9 objects 640 raw-equal bytes 11 readers 39 fields", p.stdout)
        self.assertEqual(self.doc["controls"], dict(byte=640, moved=11, omitted=11, substituted=11))
        self.assertEqual(sum(r["comparison"]["non_relocation_bytes"] for r in self.objects.values()), 552)

    def test_lazy_boundaries(self):
        for name, offset, dest in [("SETTINGS", 448, 0x1568B20), ("PRIVATE_TO_PUBLIC", 24, 0x5B09CE0)]:
            row = self.objects[name]
            self.assertEqual(bytes.fromhex(row["body"]), bytes(offset) + struct.pack("<Q", 3))
            self.assertEqual(row["relocations"], [dict(offset=0, kind=8, width=8, addend=dest)])
        self.assertEqual(self.doc["url_tables"]["lengths"], [9, 9, 40, 32])
        self.assertFalse(self.doc["url_tables"]["registered"])

    def test_method_order(self):
        methods = self.doc["methods"]
        self.assertIn("vtable.shim", methods[0]["section"])
        self.assertIn("call_once_force", methods[1]["section"])
        self.assertEqual([(f["offset"], f["addend"]) for f in self.objects["ONCE"]["relocations"]],
                         [(24, 0x5B09BF0), (32, 0x5B08120)])
        for m in methods:
            self.assertEqual(m["comparison"]["equal_non_relocation_bytes"], 66)
            self.assertEqual(m["location"][1:], [219, 49])
            self.assertEqual(m["panic_functions"], [0x1680C10, 0x5C9D1A0])

    def test_slices(self):
        self.assertEqual(self.objects["INDEXED_FIELDS"]["strings"], ["hyperliquid_index", "c"])
        self.assertEqual(self.objects["CACHE"]["strings"], ["node_artifact_2"])
        self.assertEqual(self.objects["DIRECTORY"]["strings"], ["node-artifact-2"])
        for row in self.objects.values():
            if "strings" in row:
                body = bytes.fromhex(row["body"])
                self.assertEqual(len(body), 16*len(row["strings"]))
                for i, label in enumerate(row["strings"]):
                    self.assertEqual(struct.unpack_from("<QQ", body, 16*i), (0, len(label.encode())))
