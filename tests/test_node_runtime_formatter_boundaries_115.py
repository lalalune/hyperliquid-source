"""Offline verification of the #115 formatter tables and caller evidence."""
import json
from pathlib import Path
import struct
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-012-i3927-formatter-boundaries"


class RuntimeFormatterBoundaries(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = json.loads((PACKET / "records.json").read_bytes())
        cls.compiler = json.loads((PACKET / "compiler.json").read_bytes())["tables"]

    def test_offline_replay(self):
        result = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py")], cwd=ROOT,
                                text=True, capture_output=True)
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertIn("8 tables 256 raw-equal bytes 10 function comparisons", result.stdout)
        self.assertEqual(self.doc["controls"], dict(byte=256, moved=10, omitted=10, substituted=10))

    def test_distinct_caller_evidence(self):
        self.assertEqual(len(self.doc["pairs"]), 6)
        for pair in self.doc["pairs"]:
            left, right = pair["headers"]
            self.assertEqual(right["base"], left["base"] + 32)
            self.assertEqual(pair["rejected"], left["base"] + 24)
            self.assertEqual(right["drop"], 0)
            for row in (left, right):
                r = self.doc["readers"][hex(row["base"])]
                ins = bytes.fromhex(r["raw"])
                self.assertEqual(r["instruction"] + len(ins) + struct.unpack("<i", ins[-4:])[0],
                                 row["base"])

    def test_compiled_extents_and_node_error_copies(self):
        expected = {"indexed": (0, 1), "signed": (0, 1), "status": (8, 8),
                    "hardfork": (16, 8), "overflow": (24, 8), "hex_error": (16, 8),
                    "node_error": (72, 8)}
        for role, (size, align) in expected.items():
            self.assertEqual(struct.unpack("<4Q", bytes.fromhex(self.compiler[role]["body"])),
                             (0, size, align, 0))
        rows = [r for r in self.doc["tables"] if r["role"] == "node_error"]
        self.assertEqual([[m["address"] for m in r["methods"]] for r in rows],
                         [[0x56309C0, 0x564A710], [0x5A4B050, 0x5A8A880]])
        for r in rows:
            self.assertEqual([m["comparison"]["bytes"] for m in r["methods"]], [213, 1610])
            self.assertEqual([s["offset"] for s in r["relocations"]], [0, 24])

    def test_hardfork_table_from_status_formatter(self):
        status, = [r for r in self.doc["tables"] if r["role"] == "status"]
        hardfork, = [r for r in self.doc["tables"] if r["role"] == "hardfork"]
        self.assertEqual(status["methods"][0]["destinations"]["59"], hardfork["address"])
        self.assertEqual(hardfork["methods"][0]["address"], 0x2CD5190)
        self.assertEqual(self.doc["readers"][hex(hardfork["address"])]["parent"], 0x2C7C740)
