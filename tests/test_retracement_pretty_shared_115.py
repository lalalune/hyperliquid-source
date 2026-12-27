"""Indented-JSON retracement writer 0x2915860 of node #115: stored bodies, placement and registry entry."""
import hashlib
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tests"))
from replaced_rows import unfilled  # noqa: E402
PACKET = ROOT / "research/work-items/RE-005-i3912-retracement-pretty-shared"


class RetracementPrettyShared(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location("retracement_pretty_shared_115", PACKET / "compare.py")
        cls.mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.mod)
        cls.image = cls.mod.R.Image(cls.mod.R.NODE.read_bytes())
        cls.doc = json.loads((PACKET / "comparison.json").read_text())

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-005-i3912-retracement-pretty-shared/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'compare.py', 'comparison.json', 'offline.log', 'probe.rs', 'unlinked.bin'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, rel = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), digest, rel)

    def test_stored_body_places_to_target(self):
        rec, = self.doc["records"]
        body = (PACKET / "unlinked.bin").read_bytes()
        target = self.image.body(self.mod.TARGET)
        self.assertEqual((rec["start"], rec["end"], len(body)), (0x2915860, 0x2915860 + 999, 999))
        self.assertTrue(self.mod.masked_compare(body, target, rec["relocations"])["relocation_qualified"])
        linked = self.mod.link(body, rec["placements"])
        self.assertEqual(linked, target)
        self.assertEqual(linked, (PACKET / "bodies.bin").read_bytes())
        for i, row in enumerate(rec["placements"]):
            moved = list(rec["placements"])
            moved[i] = dict(row, destination=row["destination"] + 8)
            self.assertNotEqual(self.mod.link(body, moved), target)

    def test_caller_path(self):
        self.mod.callers(self.image)

    def test_registered_once(self):
        index = json.loads((ROOT / "research/byte-windows.json").read_text())
        found = []
        for shard in index["shards"]:
            for w in json.loads((ROOT / shard).read_text())["windows"]:
                if w.get("target") == "node115" and w["start"] < 0x2915860 + 999 and 0x2915860 < w["end"]:
                    found.append((shard, w))
        self.assertEqual(len(found), 1)
        w = unfilled(found[0][1])
        self.assertEqual((w["component"], w["source"]["path"]), ("action-wire", PACKET.relative_to(ROOT).as_posix() + "/unlinked.bin"))
        self.assertNotIn("dependency", w)


if __name__ == "__main__":
    unittest.main()
