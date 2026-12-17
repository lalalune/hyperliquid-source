"""Offline corruption controls for the lower-address nonce sweep, issue #3914."""
import importlib.util
import json
from pathlib import Path
import unittest


PACKET = (Path(__file__).resolve().parents[1] / "research/work-items"
          / "RE-001-node115-l1shared-low-nonce-sweep")
SPEC = importlib.util.spec_from_file_location("nonce_sweep_115", PACKET / "verify.py")
probe = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(probe)


class NonceSweepTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.record = json.loads((PACKET / "records.json").read_bytes())
        cls.body = (PACKET / "body.bin").read_bytes()
        cls.target, cls.observation = probe.target()

    def test_complete_retain(self):
        r = self.record
        self.assertEqual(self.observation, r["target"])
        self.assertEqual(self.target.hex(), r["raw_target_hex"])
        self.assertEqual(probe.SHA, r["target_sha256"])
        self.assertEqual(len(self.body), 502)
        result = probe.validate(self.body, self.target, r["relocations"], r["compiled"])
        self.assertEqual(result, r["comparison"])
        self.assertEqual(result["equal_non_relocation_bytes"], 494)
        self.assertFalse(result["raw_equal"])
        for path, digest in r["sources"].items():
            self.assertEqual(probe.digest((PACKET / "probe" / path).read_bytes()), digest)

    def test_every_byte_and_field(self):
        r = self.record
        rejected = probe.controls(self.body, self.target, r["relocations"], r["compiled"])
        self.assertEqual(rejected, 1010)
        self.assertEqual(rejected, r["rejected"])

    def test_missing_and_duplicate(self):
        fields = self.record["relocations"]
        for bad in (fields[:1], fields + fields, list(reversed(fields))):
            with self.assertRaises(ValueError):
                probe.check_fields(bad)
