"""Packet tests. The LIVE case is skipped only when HL_NODE_115_BIN is unset."""
import copy
import hashlib
import importlib.util
import json
import os
import unittest
from pathlib import Path
from unittest.mock import patch

PACKET = Path(__file__).resolve().parents[1] / "research" / "work-items" / "RE-011-node115-record-clone-into-5b518c0"
SPEC = importlib.util.spec_from_file_location("clone_5b518c0_verify", PACKET / "verify.py")
V = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(V)


class CloneIntoTest(unittest.TestCase):
    def setUp(self):
        self.doc = json.loads((PACKET / "evidence.json").read_text())

    def check(self, r):
        self.assertEqual(r["comparison"]["diffs"], [])
        self.assertEqual(r["comparison"]["equal_non_relocation_bytes"], 495)
        self.assertEqual(r["controls"]["rejected"], r["controls"]["total"])

    def test_offline_rebuild_without_elf(self):
        with patch.object(V, "load_live", side_effect=AssertionError):
            self.check(V.verify("offline"))

    @unittest.skipUnless(os.environ.get("HL_NODE_115_BIN"), "node ELF not supplied")
    def test_live_rebuild(self):
        self.check(V.verify("live"))

    def test_live_requires_elf(self):
        with patch.dict(os.environ, {"HL_NODE_115_BIN": ""}):
            with self.assertRaisesRegex(ValueError, "missing node"):
                V.load_live()

    def test_target_metadata(self):
        t = self.doc["target"]
        self.assertEqual((t["start"], t["end"], t["cie"]), (0x5B518C0, 0x5B51AB3, 0xCA6ED8))
        self.assertFalse(t["lsda"])
        self.assertEqual(t["callers"], ["0x4ed3001"])

    def test_tampered_evidence_rejected(self):
        bad = copy.deepcopy(self.doc["target"])
        bad["body"] = "00" + bad["body"][2:]
        with self.assertRaises(ValueError):
            V.unpack(bad)

    def test_manifest(self):
        lines = (PACKET / "MANIFEST.sha256").read_text().splitlines()
        listed = {line.split(maxsplit=1)[1] for line in lines}
        actual = {str(p.relative_to(PACKET)) for p in PACKET.rglob("*")
                  if p.is_file() and not {"target", "__pycache__"} & set(p.parts)}
        self.assertEqual(listed, actual - {"MANIFEST.sha256"})
        for line in lines:
            digest, path = line.split(maxsplit=1)
            self.assertEqual(hashlib.sha256((PACKET / path).read_bytes()).hexdigest(), digest)


if __name__ == "__main__":
    unittest.main()
