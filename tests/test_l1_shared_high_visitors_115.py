"""RE-001 #3914. No placed credit for the 15 upper visitor descriptions."""
import sys
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
from replaced_rows import ReplacedRows  # noqa: E402
PACKET = ROOT / "research/work-items/RE-001-node115-l1shared-high-visitors"
SPEC = importlib.util.spec_from_file_location("upper_visitors", PACKET / "verify.py")
v = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(v)


class UpperVisitors(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.node = v.tag3.Image(v.tag3.NODE, True)
        cls.data = json.loads((PACKET / "records.json").read_bytes())
        cls.bodies = (PACKET / "bodies.bin").read_bytes()

    def test_registered_source_and_literal(self):
        shard = json.loads((ROOT / "research/byte-windows/fp-l1-shared.json").read_bytes())
        starts = {r["start"] for r in self.data["records"]}
        rows = [w for w in shard["windows"] if w["start"] in starts]
        chain = ReplacedRows(ROOT, json.loads((ROOT / "research/byte-windows.json").read_bytes()))
        body = (PACKET / "bodies.bin").relative_to(ROOT).as_posix()
        windows = {w["start"]: chain.pinned(w, lambda old: old["source"]["path"] == body) for w in rows}
        self.assertEqual(len(self.data["records"]), 15)
        self.assertEqual(self.data["source_sha256"], v.digest((PACKET / "probe.rs").read_bytes()))
        for i, r in enumerate(self.data["records"]):
            a = r["start"]
            w = windows[a]
            self.assertGreaterEqual(a, 0x44db400)
            self.assertEqual(w["end"], a+25)
            self.assertEqual(ROOT / w["source"]["path"], PACKET / "bodies.bin")
            self.assertEqual(w["source"]["offset"], i*25)
            self.assertEqual(ROOT / w["relocations"]["path"], PACKET / "records.json")
            self.assertEqual(w["relocations"]["pointer"], ["records", i, "relocations"])
            code = self.bodies[i*25:i*25+25]
            self.assertEqual(v.digest(code), w["source"]["body_sha256"])
            target = self.node.function(a, 25)
            text = r["text"].encode()
            self.assertIn(r["text"], w["label"])
            dest = v.literal_va(target, a, text)
            self.assertEqual(dest, r["target_literal"])
            result = v.validate(code, target, text, self.node.read(".rodata", dest, len(text)),
                                r["relocations"][0])
            self.assertEqual(result, r["comparison"])
            self.assertEqual(result["equal_non_relocation_bytes"], 21)
            self.assertFalse(result["raw_equal"])

    def test_wrong_equal_length_text(self):
        self.assertEqual(v.controls(self.node, self.bodies, self.data["records"]), 75)
        agent = self.node.function(0x4d9c470, 25)
        with self.assertRaisesRegex(ValueError, "wrong literal"):
            v.validate(self.bodies[150:175], agent, b"struct AgentTracker", b"struct UserAndNonce", v.FIELD)
