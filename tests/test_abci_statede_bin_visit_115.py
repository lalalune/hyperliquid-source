"""Replay checks for RE-009-node115-abci-statede-bin-visit (0x47e33c0)."""
import hashlib
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-009-node115-abci-statede-bin-visit"


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class StateDeBinVisit(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.select = load("abci_statede_bin_select", PACKET / "select.py")
        cls.census = cls.select.census()
        cls.doc = cls.census.verify()

    def test_manifest(self):
        self.assertEqual({line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()}, {'README.md', 'bodies.bin', 'census.json', 'offline.log', 'plan.json', 'select.py'})
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, rel = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), digest, rel)

    def test_one_abci_window(self):
        self.assertEqual(self.doc["windows_total"], 1)
        w = self.doc["windows"][0]
        self.assertEqual((w["start"], w["end"], w["component"], w["dependency"]), (0x47e33c0, 0x47e3434, "abci", None))
        self.assertEqual(w["raw_equal_bytes"], 102)
        self.assertIn("AbciStateDe as serde_core::de::Deserialize", w["symbol"])
        self.assertIn("visit_seq", w["symbol"])

    def test_target_names_the_record(self):
        t = self.census.Target()
        texts = self.select.expected_strs(t, 0x47e33c0, 116)
        self.assertIn(b"struct AbciStateDe with 1 element", texts)

    def test_flipped_unmasked_byte_fails(self):
        import byte_progress
        w = self.doc["windows"][0]
        body = (PACKET / "bodies.bin").read_bytes()
        t = self.census.Target()
        target = t.read(w["start"], w["end"] - w["start"])
        self.assertTrue(byte_progress.compare(body, target, w["relocations"])["relocation_qualified"])
        bad = bytearray(body)
        bad[1] ^= 0x01
        self.assertFalse(byte_progress.compare(bytes(bad), target, w["relocations"])["relocation_qualified"])

    def test_registered_row_equals_the_packet(self):
        sys.path.insert(0, str(ROOT / "tools"))
        import byte_progress
        rows = [r for r in byte_progress.load_registry(ROOT)["windows"] if r["id"] == "node115-abci-sdbin-47e33c0"]
        self.assertEqual(len(rows), 1)
        r, w = rows[0], self.doc["windows"][0]
        self.assertEqual((r["start"], r["end"], r["component"]), (w["start"], w["end"], "abci"))
        orig = r
        while orig["source"]["path"] != "research/work-items/RE-009-node115-abci-statede-bin-visit/bodies.bin" and "prior_candidate" in orig:
            orig = orig["prior_candidate"]
        self.assertEqual(orig["source"]["body_sha256"], w["body_sha256"])
        self.assertEqual(orig["source"]["path"], "research/work-items/RE-009-node115-abci-statede-bin-visit/bodies.bin")


if __name__ == "__main__":
    unittest.main()
