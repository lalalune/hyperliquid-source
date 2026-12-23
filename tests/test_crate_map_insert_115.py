"""Check the crate-map insert_recursing rebuild (RE-002-node115-crate-map-insert) and its registry rows."""
import importlib.util
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-node115-crate-map-insert"
sys.path.insert(0, str(ROOT / "tools"))
from byte_progress import compare, load_registry  
spec = importlib.util.spec_from_file_location("crate_map_insert", PACKET / "rebuild.py")
packet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packet)


class CrateMapInsert(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = json.loads((PACKET / "records.json").read_bytes())
        cls.code = (PACKET / "bodies.bin").read_bytes()
        cls.node = packet.Image(packet.NODE)

    def test_replay_reproduces_the_packet(self):
        doc, code = packet.run()
        self.assertEqual(doc, self.doc)
        self.assertEqual(code, self.code)
        self.assertEqual(doc["totals"], dict(windows=1, bytes=3092))

    def test_registry_compare_and_controls(self):
        self.assertTrue(packet.controls(self.doc, self.code))
        for r in self.doc["records"]:
            src = self.code[r["source_offset"]:r["source_offset"] + r["size"]]
            self.assertTrue(compare(src, self.node.read(r["start"], r["size"]), r["relocations"])["relocation_qualified"])
            bad = src[:1] + bytes([src[1] ^ 1]) + src[2:]
            self.assertFalse(compare(bad, self.node.read(r["start"], r["size"]), r["relocations"])["relocation_qualified"])

    def test_registry_rows(self):
        rows = [w for w in load_registry(ROOT)["windows"] if w["id"].startswith("node115-crate-map-insert-")]
        self.assertEqual([(w["start"], w["end"]) for w in rows], [(0x1497040, 0x1497c54)])
        for w in rows:
            self.assertEqual((w["component"], w["dependency"]), ("foundation", "rust-alloc"))


if __name__ == "__main__":
    unittest.main()
