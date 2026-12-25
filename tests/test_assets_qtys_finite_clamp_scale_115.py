"""RE-004 (#3908): six #115 quantity scaling functions and their shared clamp."""
import hashlib
import importlib.util
import json
import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-004-i3908-qtys-finite-clamp-scale"
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress


class QtysFiniteClampScaleTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location("re004_fclamp_build", PACKET / "build.py")
        cls.build = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.build)
        cls.target = cls.build.Target()
        cls.doc = json.loads((PACKET / "windows.json").read_text())

    def test_committed_bodies_match_target(self):
        self.assertEqual(self.build.verify(self.target), (6, 1483, 1270))

    def test_target_constants(self):
        self.assertEqual(self.target.at(0x459360, 8), struct.pack("<d", 2.0 ** 63))
        self.assertEqual(self.target.at(0x459808, 8), struct.pack("<d", -2.0 ** 63))
        values = [x.get("value") for ops in self.doc["operands"] for o in ops for x in o.get("equal", [])]
        self.assertEqual(values.count("000000000000e043"), 16)

    def test_wrong_byte_is_rejected(self):
        body = bytearray((PACKET / "bodies.bin").read_bytes())
        w = self.doc["windows"][1]
        want = self.target.at(w["start"], w["end"] - w["start"])
        mask = {r["offset"] + k for r in self.doc["relocations"][1] for k in range(4)}
        got = body[w["source_offset"]:]
        self.assertEqual([i for i in range(len(want)) if got[i] != want[i] and i not in mask], [])
        got[0] ^= 1
        self.assertEqual([i for i in range(len(want)) if got[i] != want[i] and i not in mask], [0])

    def test_registry_entries(self):
        reg = {}
        for w in byte_progress.load_registry(ROOT)["windows"]:
            reg.setdefault(w["start"], []).append(w)
        for i, w in enumerate(self.doc["windows"]):
            hit = reg[w["start"]]
            self.assertEqual(len(hit), 1)
            self.assertEqual((hit[0]["id"], hit[0]["end"], hit[0]["component"]), (w["id"], w["end"], w["component"]))
            cur = hit[0]
            exp_ev = (PACKET / "windows.json").relative_to(ROOT).as_posix()
            while cur.get("relocations", {}).get("path") != exp_ev and "prior_candidate" in cur:
                cur = cur["prior_candidate"]
            self.assertEqual(cur["relocations"]["pointer"], ["relocations", i])

    def test_manifest(self):
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            want, rel = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), want, rel)


if __name__ == "__main__":
    unittest.main()
