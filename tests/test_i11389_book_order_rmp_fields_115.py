"""Offline recheck and corruption controls for RE-002-i11389-book-order-rmp-fields."""
import importlib.util
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-i11389-book-order-rmp-fields"
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402
import verify_packets  # noqa: E402

EXTENTS = [(0x260E390, 224), (0x2CE87B0, 224), (0x37BCC50, 224), (0x44F69E0, 224), (0x44F83E0, 264),
           (0x44FA140, 167), (0x520C9E0, 167), (0x520CC50, 224), (0x5AAFA90, 224)]


class BookOrderFieldTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location("book_order_fields_census", PACKET / "census.py")
        cls.census = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.census)
        cls.doc = json.loads((PACKET / "census.json").read_text())
        cls.bodies = (PACKET / "bodies.bin").read_bytes()
        cls.node = cls.census.Node()

    def test_records_and_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-i11389-book-order-rmp-fields/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'census.json', 'census.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/main.rs', 'insn_diff.py', 'licenses.json', 'offline.log'])
        self.census.verify()
        for digest, rel in verify_packets.parse_manifest(PACKET / "MANIFEST.sha256"):
            self.assertEqual(self.census.sha((PACKET / rel).read_bytes()), digest, rel)

    def test_extents_keys_and_callers(self):
        recs = self.doc["records"]
        self.assertEqual([(r["start"], r["bytes"]) for r in recs], EXTENTS)
        keys = {}
        for r in recs:
            body = self.bodies[r["source_offset"]:r["source_offset"] + r["bytes"]]
            keys[r["start"]] = self.census.key_of(body)
            self.assertEqual(self.census.key_of(self.node.code(r["start"], r["end"])), keys[r["start"]])
            site, _ = self.census.CALLER[r["start"]]
            self.assertEqual(self.node.code(site, site + 1), b"\xe8")
            self.assertEqual(site + 5 + struct.unpack("<i", self.node.code(site + 1, site + 5))[0], r["start"])
        self.assertEqual(sorted(set(keys.values())), ["c", "o", "t"])
        self.assertEqual(keys[0x44F83E0], "t")

    def test_tif_callee_is_equal(self):
        t = next(r for r in self.doc["records"] if r["start"] == 0x44F83E0)
        self.assertIn((0x4497590, "equal outside relocations"), [(c["destination"], c["body"]) for c in t["calls"]])
        rows = [c for r in self.doc["records"] for c in r["calls"]]
        self.assertEqual([c for c in rows if c["body"] == "different bytes"], [])

    def test_labels_and_components(self):
        delta = self.census.build_delta(self.doc["records"], "x", "y")
        comp = {w["start"]: w["component"] for w in delta["windows"]}
        self.assertEqual({s for s, c in comp.items() if c == "exchange"}, {0x2CE87B0, 0x37BCC50, 0x5AAFA90})
        self.assertEqual({c for c in comp.values()}, {"orderbook", "exchange"})
        for w in delta["windows"]:
            self.assertEqual((w["dependency"], w["dependency_identity"]), ("vendored-crates", "vendored-crates:rmp-serde"))
            self.assertIn("Reserve" if w["component"] == "exchange" else "resting order", w["label"])

    def test_changed_code_is_rejected(self):
        r = self.doc["records"][4]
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
