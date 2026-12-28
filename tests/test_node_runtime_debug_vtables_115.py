"""RE-012 #3927. Compare the Rust objects and all eleven relocated pointers."""
from hashlib import sha256
import json
import struct
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-012-i3927-debug-vtables"


class DebugVtables115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = json.loads((PACKET / "records.json").read_bytes())

    def test_fresh_build_and_controls(self):
        result = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py")], cwd=ROOT,
                                text=True, capture_output=True)
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertIn("10 tables 320 raw-equal bytes", result.stdout)
        self.assertEqual(self.doc["controls"], dict(byte=320, moved=11, omitted=11, substituted=11))

    def test_table_extents_layouts_and_method_counts(self):
        tables = self.doc["tables"]
        self.assertEqual(len(set(t["address"] for t in tables)), 10)
        self.assertEqual(len(self.doc["parents"]), 3)
        self.assertEqual(len(self.doc["methods"]), 9)
        self.assertEqual(sum(len(t["relocations"]) for t in tables), 11)
        layouts = {"&AbciDigest": (8, 8), "&L1Hash": (8, 8), "AbciDigest": (32, 1),
                   "L1Hash": (32, 1), "String": (24, 8), "Chain": (1, 1)}
        for t in tables:
            size, align = layouts[t["role"]]
            self.assertEqual(struct.unpack("<4Q", bytes.fromhex(t["body"])), (0, size, align, 0))
            self.assertEqual([r["offset"] for r in t["relocations"]], [0, 24] if t["role"] == "String" else [24])
            self.assertTrue(t["comparison"]["raw_equal"])
            for r in t["relocations"]:
                self.assertIn(hex(r["addend"]), self.doc["methods"])
        self.assertEqual(sum(t["comparison"]["non_relocation_bytes"] for t in tables), 232)

    def test_chain_alternative_and_caller_copies(self):
        methods = self.doc["methods"]
        self.assertEqual([k for k, v in methods.items() if not v["comparison"]["relocation_qualified"]],
                         ["0x564d360"])
        alt = methods["0x564d360"]["alternate"]
        self.assertEqual(alt["names"], ["Local", "Sandbox", "Testnet", "Mainnet"])
        self.assertEqual(alt["comparison"]["equal_non_relocation_bytes"], 36)
        callers = self.doc["parents"]
        self.assertEqual(callers["0x564a710"]["compiled"], callers["0x5a8a880"]["compiled"])
        for role in ("L1Hash", "AbciDigest"):
            def targets(name):
                return [t["relocations"][0]["addend"] for t in self.doc["tables"] if t["role"] == name]
            self.assertEqual(len(set(targets(role))), 2)
            self.assertEqual(len(set(targets("&" + role))), 1)

    def test_manifest(self):
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)
