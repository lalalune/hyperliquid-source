"""Offline recheck and corruption controls for RE-002-i11389-cloid-tracker-maps."""
import importlib.util
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-002-i11389-cloid-tracker-maps'
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress  # noqa: E402
import verify_packets  # noqa: E402


class CloidTrackerMapsTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location('cloid_tracker_maps_census', PACKET / 'census.py')
        cls.census = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.census)
        cls.doc = json.loads((PACKET / 'census.json').read_text())
        cls.bodies = (PACKET / 'bodies.bin').read_bytes()

    def test_records_and_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-i11389-cloid-tracker-maps/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'census.json', 'census.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/main.rs', 'insn_diff.py', 'licenses.json', 'offline.log'])
        self.census.verify()
        for digest, rel in verify_packets.parse_manifest(PACKET / 'MANIFEST.sha256'):
            self.assertEqual(self.census.sha((PACKET / rel).read_bytes()), digest, rel)

    def test_library_callees_never_contradict_the_target(self):
        rows = [c for r in self.doc['records'] for c in r['calls']]
        self.assertEqual([c for c in rows if c['body'] == 'different bytes'], [])

    def test_label_and_dependency(self):
        delta = self.census.build_delta(self.doc["records"], "x", "y")
        self.assertEqual([(w["start"], w["end"]) for w in delta["windows"]],
                         [(0x434DCA0, 0x434DDC7), (0x4715D00, 0x4715F26), (0x4716730, 0x47167EC)])
        tracker = delta["windows"].pop(0)
        self.assertEqual(tracker["component"], "orderbook")
        self.assertNotIn("dependency", tracker)
        self.assertTrue(tracker["label"].startswith("Client order id tracker remove"))
        labels = [w["label"] for w in delta["windows"]]
        self.assertTrue(labels[0].startswith("indexmap 2.7.1 IndexMap::swap_remove for the spot user map"))
        self.assertIn("spot user map", labels[0])
        self.assertTrue(labels[1].startswith("indexmap 2.7.1 IndexMap::get for the client order id tracker map"))
        for w in delta["windows"]:
            self.assertEqual(w["dependency_identity"], "vendored-crates:indexmap")

    def test_no_tiny_bodies(self):
        self.assertTrue(all(r["bytes"] >= self.census.MIN_BYTES for r in self.doc["records"]))

    def test_changed_code_and_extent_are_rejected(self):
        node = self.census.Node()
        r = self.doc['records'][0]
        body = bytearray(self.bodies[r['source_offset']:r['source_offset'] + r['bytes']])
        target = node.code(r['start'], r['end'])
        covered = {i for x in r['relocations'] for i in range(x['offset'] - 4, x['offset'] + 4)}
        body[next(i for i in range(len(body)) if i not in covered)] ^= 1
        self.assertFalse(byte_progress.compare(bytes(body), target, r['relocations'])['relocation_qualified'])
        self.assertNotIn(r['end'] - 1, [node.fdes[r['start']]])


if __name__ == '__main__':
    unittest.main()
