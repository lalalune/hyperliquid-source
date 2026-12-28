"""Six #115 supervisor closures and the paired client-block adapter and drop."""
import json
from pathlib import Path
import struct
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-012-i3927-thread-closure-tables"


class RuntimeThreadClosures(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = json.loads((PACKET / "records.json").read_bytes())
        cls.compiler = json.loads((PACKET / "compiler.json").read_bytes())["tables"]

    def test_replay(self):
        result = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py")], cwd=ROOT,
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertIn("8 launch sites 6 tables 192 raw-equal bytes", result.stdout)
        self.assertEqual(self.doc["controls"], dict(byte=192, moved=11, omitted=11, substituted=11))

    def test_two_callers_same_pair(self):
        sites = [s for s in self.doc["sites"] if s["name"] == "node handle client blocks"]
        self.assertEqual([s["site"] for s in sites], ["0x2aee360", "0x2cb9890"])
        self.assertEqual({s["vtable"] for s in sites}, {"0x64471a0"})
        source = self.compiler["client"]
        self.assertEqual(struct.unpack("<4Q", bytes.fromhex(source["body"])), (0, 1816, 8, 0))
        table, = [t for t in self.doc["tables"] if t["address"] == 0x64471A0]
        drop, call = table["methods"]
        self.assertEqual((drop["address"], call["address"]), (0x2A93C50, 0x2A92960))
        for m, generated in zip((drop, call), source["methods"], strict=True):
            self.assertEqual(m["unwind"], generated["unwind"])
            placed = bytes.fromhex(m["placement"]["body"])
            for ref in m["placement"]["destinations"]:
                pos = ref["offset"]
                self.assertEqual(m["address"] + pos + 4 + struct.unpack_from("<i", placed, pos)[0],
                                 ref["target"])
        self.assertEqual([r["target"] for r in drop["placement"]["destinations"][:5]],
                         [0x2AAEA40, 0x2A93270, 0x2AC6C80, 0x2A93270, 0x2AC6C80])
        self.assertEqual([r["target"] for r in call["placement"]["destinations"][:3]],
                         [0x64E71D0, 0x2AAEA40, 0x2AAEA40])
        self.assertEqual(call["placement"]["destinations"][0]["indirect"], 0x5A6E1E0)

    def test_shorter_and_longer_methods_are_not_counted(self):
        methods = [m for t in self.doc["tables"] for m in t["methods"]]
        self.assertEqual(len(methods), 11)
        self.assertEqual({m["address"] for m in methods if "comparison" not in m},
                         {0x4E4CBB0, 0x5A35F50, 0x5A579D0, 0x5A34440, 0x5A5BA50, 0x5A35480})
        for m in methods:
            self.assertEqual("comparison" in m, m["source_size"] == m["target_size"])
        alerter, = [t for t in self.doc["tables"] if t["role"] == "alerter"]
        self.assertEqual(alerter["constructor"]["field"], 1529)
        self.assertEqual([r["offset"] for r in alerter["relocations"]], [24])

    def test_rebuild_rejects_false_matches_and_altered_placements(self):
        # Run in a subprocess because the verifier also loads sibling evidence modules.
        script = """
from copy import deepcopy
import json
from verify import HERE, reproducible
obj = json.loads((HERE / 'compiler.json').read_bytes())
repeat = json.loads((HERE / 'artifact-repeat.json').read_bytes())
other = deepcopy(obj)
other['tables']['artifact'] = repeat
assert reproducible(obj) == reproducible(other)
repeat['methods'][0]['fields'][0]['offset'] += 1
assert reproducible(obj) != reproducible(other)
repeat['methods'][1]['body'] = '00' * 2795
try:
    reproducible(other)
except ValueError as e:
    assert 'new artifact extent' in str(e)
else:
    raise AssertionError('unreviewed callback passed')
"""
        result = subprocess.run([sys.executable, "-B", "-c", script], cwd=PACKET, capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
