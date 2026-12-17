"""Offline checks for RE-015-node115-constants-visit-enum-placement (#3909)."""

import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-015-node115-constants-visit-enum-placement"
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import load_registry  # noqa: E402

spec = importlib.util.spec_from_file_location("re015_visit_enum", PACKET / "verify.py")
V = importlib.util.module_from_spec(spec)
spec.loader.exec_module(V)


@unittest.skipUnless((ROOT / "artifacts/node/115/hl-node").exists(), "node #115 binary required")
class ConstantsVisitEnumPlacement115(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rec, cls.linked = V.derive()
        cls.source = json.loads((V.SOURCE / "records.json").read_text())["records"][0]

    def test_records_reproduce(self):
        self.assertEqual(self.rec, json.loads((PACKET / "records.json").read_text()))
        self.assertEqual(self.linked, (PACKET / "linked.bin").read_bytes())
        self.assertEqual((self.rec["equal_before"], self.rec["equal_after"]), (1215, 1223))
        self.assertEqual(self.rec["witness"], [0x14BE630])
        self.assertEqual(self.rec["rejected_callee_copies"], self.rec["callee_copies"] - 1)

    def test_corrupt_inputs_are_rejected(self):
        node = V.Node()
        entries = list(self.source["relocations"][1]["entries"])
        self.assertEqual(V.find_table(node, entries), 0x463F48)
        entries[40] += 1
        with self.assertRaises(AssertionError):
            V.find_table(node, entries)
        body = bytearray((V.SOURCE / "bodies.bin").read_bytes())
        body[100] ^= 1
        self.assertNotEqual(V.link(bytes(body), self.rec["placements"]), node.code(V.START))

    def test_registry_keeps_the_compiler_body_masked(self):
        """The destinations are decoded from the node, so they earn no raw-equal credit."""
        window, = [w for w in load_registry(ROOT)["windows"] if w["start"] == V.START]
        self.assertIsNotNone(window["relocations"])
        self.assertEqual(window["source"]["path"], str((V.SOURCE / "bodies.bin").relative_to(ROOT)))
        self.assertEqual(window["source"]["body_sha256"], self.rec["source_body_sha256"])


if __name__ == "__main__":
    unittest.main()
