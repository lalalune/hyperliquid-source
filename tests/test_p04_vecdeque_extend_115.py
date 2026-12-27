"""Offline recheck and corruption controls for RE-002-p04-vecdeque-extend-intoiter."""
import importlib.util
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-p04-vecdeque-extend-intoiter"
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402
import verify_packets  # noqa: E402

EXTENTS = [(0x248B4B0, 575), (0x57C3090, 575)]
DROPS = {0x248B4B0: 0x2823630, 0x57C3090: 0x59D5A00}


class VecDequeExtendTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location("p04_vecdeque_extend_census", PACKET / "census.py")
        cls.census = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.census)
        cls.doc = json.loads((PACKET / "census.json").read_text())
        cls.bodies = (PACKET / "bodies.bin").read_bytes()
        cls.node = cls.census.Node()

    def test_records_and_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-p04-vecdeque-extend-intoiter/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'census.json', 'census.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/main.rs', 'licenses.json', 'offline.log'])
        self.census.verify()
        for digest, rel in verify_packets.parse_manifest(PACKET / "MANIFEST.sha256"):
            self.assertEqual(self.census.sha((PACKET / rel).read_bytes()), digest, rel)

    def test_extents_callers_and_callees(self):
        recs = self.doc["records"]
        self.assertEqual([(r["start"], r["bytes"]) for r in recs], EXTENTS)
        for r in recs:
            for site in self.census.CALLERS[r["start"]]:
                self.assertEqual(self.node.code(site, site + 1), b"\xe8")
                self.assertEqual(site + 5 + struct.unpack("<i", self.node.code(site + 1, site + 5))[0], r["start"])
            rows = {c["destination"]: c["body"] for c in r["calls"]}
            self.assertEqual(rows[DROPS[r["start"]]], "equal outside relocations")
            self.assertNotIn("different bytes", rows.values())

    def test_labels_and_components(self):
        delta = self.census.build_delta(self.doc["records"], "x", "y")
        for w in delta["windows"]:
            self.assertEqual((w["component"], w["dependency"]), ("foundation", "rust-alloc"))
            self.assertIn("representative", w["label"])

    def test_changed_code_is_rejected(self):
        for r in self.doc["records"]:
            body = bytearray(self.bodies[r["source_offset"]:r["source_offset"] + r["bytes"]])
            target = self.node.code(r["start"], r["end"])
            self.assertTrue(byte_progress.compare(bytes(body), target, r["relocations"])["relocation_qualified"])
            covered = {i for x in r["relocations"] for i in range(x["offset"] - 4, x["offset"] + 4)}
            body[next(i for i in range(len(body)) if i not in covered)] ^= 1
            self.assertFalse(byte_progress.compare(bytes(body), target, r["relocations"])["relocation_qualified"])
            with self.assertRaises(ValueError):
                byte_progress.compare(bytes(body[:-1]), target, r["relocations"])


if __name__ == "__main__":
    unittest.main()
