import sys
import importlib.util
import json
import unittest
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
<<<<<<< HEAD
sys.path.insert(0, str(ROOT / "tools"))
from packet_files import packet_row  # noqa: E402
=======
sys.path.insert(0, str(ROOT / "tests"))
from replaced_rows import packet_rows  # noqa: E402
>>>>>>> origin/main
PACKET = ROOT / "research/work-items/RE-008-node115-consensus-links-drop-bytes"
WID = "node115-fp-re008-links-drop-5a3aaf0"


class LinksDropBytes(unittest.TestCase):
    def load(self):
        spec = importlib.util.spec_from_file_location("links_drop_rebuild", PACKET / "rebuild.py")
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod

    def test_relocation_qualified_window_and_destinations(self):
        mod = self.load()
        if not mod.TARGET.exists():
            self.skipTest("node 115 artifact not materialized")
        (c,) = mod.check()
        self.assertEqual((c["bytes"], c["relocation_bytes"], c["equal_non_relocation_bytes"]), (240, 40, 200))
        self.assertTrue(c["relocation_qualified"])

    def test_records_callers_and_controls(self):
        (r,) = json.loads((PACKET / "records.json").read_text())["records"]
        self.assertEqual((r["start"], r["end"]), (0x5a3aaf0, 0x5a3abe0))
        self.assertEqual(len(r["direct_callers"]), 17)
        dests = [d.get("direct_call") for d in r["target_relocation_destinations"]]
        self.assertEqual(dests.count(0x5a3a1e0), 2)
        self.assertIn(0x581c180, dests)
        self.assertEqual(sorted(c["name"] for c in r["controls"]),
                         ["codegen-units=1", "codegen-units=16", "codegen-units=4", "codegen-units=8"])
        for c in r["controls"]:
            self.assertFalse(c["same_length"])

    def test_registry_row(self):
        reg = json.loads((ROOT / "research/byte-windows.json").read_text())
        rows = [w for w in reg["windows"] if w["id"] == WID]
        self.assertEqual(len(rows), 1)
        self.assertEqual((rows[0]["start"], rows[0]["end"], rows[0]["component"]), (0x5a3aaf0, 0x5a3abe0, "consensus"))
<<<<<<< HEAD
        self.assertEqual(packet_row(rows[0], PACKET.name)["relocations"]["pointer"], ["records", 0, "relocations"])
=======
        rows = packet_rows(ROOT, rows, PACKET.name)
        self.assertEqual(rows[0]["relocations"]["pointer"], ["records", 0, "relocations"])
>>>>>>> origin/main


if __name__ == "__main__":
    unittest.main()
