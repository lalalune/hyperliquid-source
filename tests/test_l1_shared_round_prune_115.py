"""Round prune replay and rejection controls for Linux node #115."""
import copy
from hashlib import sha256
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PKT = ROOT / "research/work-items/RE-001-i3914-round-prune-115"
spec = importlib.util.spec_from_file_location("round_prune", PKT / "verify.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)


class RoundPrune(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.target = v.uc.load_target()
        cls.doc = json.loads((PKT / "records.json").read_bytes())
        cls.body = (PKT / "prune.bin").read_bytes()
        cls.args = [cls.body, cls.doc["fields"], cls.doc["unwind"], cls.doc["control"]]

    def test_body(self):
        doc, placed = v.compare(self.target, *self.args)
        self.assertEqual(doc, self.doc)
        self.assertEqual(placed, (PKT / "placed.bin").read_bytes())
        self.assertEqual(placed, self.target.body(v.START, 2374))
        self.assertEqual(sum(x == y for x, y in zip(self.body, placed, strict=True)), 2239)

    def test_unmasked_opcode(self):
        bad = self.body[:0x40] + b"\xe9" + self.body[0x41:]
        with self.assertRaisesRegex(ValueError, "instructions"):
            v.compare(self.target, bad, *self.args[1:])

    def test_missing_or_repeated_field(self):
        fields = self.doc["fields"]
        with self.assertRaisesRegex(ValueError, "field count"):
            v.compare(self.target, self.body, fields[1:], *self.args[2:])
        with self.assertRaisesRegex(ValueError, "overlap"):
            v.compare(self.target, self.body, fields[:-1] + [fields[1]], *self.args[2:])

    def test_slot_identity(self):
        fields = copy.deepcopy(self.doc["fields"])
        fields[2][3] = "_rjem_sdallocx"
        with self.assertRaisesRegex(ValueError, "indirect call"):
            v.compare(self.target, self.body, fields, *self.args[2:])

    def test_frame(self):
        with self.assertRaisesRegex(ValueError, "unwind lsda"):
            v.compare(self.target, self.body, self.doc["fields"],
                      dict(self.doc["unwind"], lsda=""), self.doc["control"])

    def test_registry_and_manifest(self):
        import byte_progress
        windows = byte_progress.load_registry(ROOT)["windows"]
        row, = [w for w in windows if w["target"] == "node115"
                and w["start"] < v.START + v.SIZE and v.START < w["end"]]
        self.assertEqual((row["component"], row["start"], row["end"]), ("l1-shared", v.START, v.START+v.SIZE))
        self.assertEqual(row["source"]["body_sha256"], self.doc["placed_sha256"])
        self.assertEqual(row["target_body_sha256"], self.doc["placed_sha256"])
        self.assertNotIn("relocations", row)
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-i3914-round-prune-115/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'build.py', 'candidate.json', 'placed.bin', 'prune.bin', 'records.json', 'verify.py'])
        for line in (PKT / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split("  ", 1)
            self.assertEqual(sha256((PKT / name).read_bytes()).hexdigest(), digest)
