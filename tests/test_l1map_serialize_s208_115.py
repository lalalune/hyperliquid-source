"""L1Map::serialize (rmp_serde, 208-byte pairs) of node #115: stored body, copies and registry entry."""
import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-node115-l1map-serialize-s208"


class L1MapSerializeS208(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location("l1map_serialize_s208_115", PACKET / "compare.py")
        cls.mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.mod)
        cls.image = cls.mod.R.Image(cls.mod.R.NODE.read_bytes())
        cls.doc = json.loads((PACKET / "comparison.json").read_text())
        cls.body = (PACKET / "unlinked.bin").read_bytes()

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-node115-l1map-serialize-s208/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'compare.py', 'comparison.json', 'crate/Cargo.lock', 'crate/Cargo.toml', 'crate/b/Cargo.toml', 'crate/b/src/main.rs', 'crate/l/Cargo.toml', 'crate/l/src/lib.rs', 'offline.log', 'unlinked.bin'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, rel = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), digest, rel)

    def test_registered_body_places_to_target(self):
        rec, = self.doc["records"]
        target = self.image.body(0x2d56200)
        self.assertEqual((rec["start"], rec["end"], len(self.body)), (0x2d56200, 0x2d56200 + 228, 228))
        linked = self.mod.link(0x2d56200, self.body, rec["placements"])
        self.assertEqual(linked, target)
        self.assertEqual(linked, (PACKET / "bodies.bin").read_bytes())

    def test_copies_masked_equal(self):
        masks = self.doc["records"][0]["relocations"]
        starts = [c["start"] for c in self.doc["copies_not_registered"]]
        self.assertEqual(starts, self.mod.COPIES)
        for c in self.doc["copies_not_registered"]:
            target = self.image.body(c["start"])
            self.assertTrue(self.mod.masked_compare(self.body, target, masks)["relocation_qualified"], hex(c["start"]))
            self.assertEqual(self.image.operand(c["start"], masks[0]["offset"]), c["call_destination"])

    def test_caller_key(self):
        self.assertEqual(self.mod.caller(self.image), "u")

    def test_registered_once(self):
        index = json.loads((ROOT / "research/byte-windows.json").read_text())
        found = []
        for shard in index["shards"]:
            for w in json.loads((ROOT / shard).read_text())["windows"]:
                if w.get("target") == "node115" and w["start"] < 0x2d56200 + 228 and 0x2d56200 < w["end"]:
                    found.append(w)
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["component"], "foundation")
        orig = found[0].get("prior_candidate") or found[0]
        self.assertEqual(orig["source"]["path"], PACKET.relative_to(ROOT).as_posix() + "/unlinked.bin")


if __name__ == "__main__":
    unittest.main()
