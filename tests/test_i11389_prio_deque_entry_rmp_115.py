"""Offline recheck and corruption controls for RE-002-i11389-prio-deque-entry-rmp."""
import importlib.util
import json
from pathlib import Path
import struct
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-i11389-prio-deque-entry-rmp"
sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402
import verify_packets  # noqa: E402

EXTENTS = [(0x4494BF0, 276), (0x4496850, 318), (0x518FC40, 276), (0x5191920, 318)]
SITES = {0x4496850: [0x450C042, 0x450C091, 0x450C0CC, 0x450C17C],
         0x5191920: [0x4FF2602, 0x4FF2651, 0x4FF269C, 0x4FF274D],
         0x4494BF0: [0x416FE4C, 0x4496943], 0x518FC40: [0x52EAE0C, 0x5191A13]}


class PrioDequeEntryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location("prio_deque_entry_census", PACKET / "census.py")
        cls.census = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.census)
        cls.doc = json.loads((PACKET / "census.json").read_text())
        cls.bodies = (PACKET / "bodies.bin").read_bytes()
        cls.node = cls.census.Node()

    def test_records_and_manifest(self):
        self.census.verify()
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-i11389-prio-deque-entry-rmp/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'census.json', 'census.py', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/main.rs', 'licenses.json', 'offline.log'])
        for digest, rel in verify_packets.parse_manifest(PACKET / "MANIFEST.sha256"):
            self.assertEqual(self.census.sha((PACKET / rel).read_bytes()), digest, rel)

    def test_extents_and_callers(self):
        self.assertEqual([(r["start"], r["bytes"]) for r in self.doc["records"]], EXTENTS)
        for start, sites in SITES.items():
            for site in sites:
                self.assertEqual(self.node.code(site, site + 1), b"\xe8")
                self.assertEqual(site + 5 + struct.unpack("<i", self.node.code(site + 1, site + 5))[0], start)

    def test_keys(self):
        for r in self.doc["records"]:
            code = self.node.code(r["start"], r["end"])
            keys = []
            for i in range(len(code) - 12):
                if code[i:i + 3] == b"\x48\x8d\x35" and code[i + 7:i + 12] == b"\xba\x01\x00\x00\x00":
                    dest = r["start"] + i + 7 + struct.unpack("<i", code[i + 3:i + 7])[0]
                    keys.append(chr(self.node.data[dest]))  # .rodata: file offset == address
            self.assertEqual(keys, ["t", "k"] if r["bytes"] == 318 else ["r", "o"])

    def test_collect_str_callee_is_equal(self):
        for r in [r for r in self.doc["records"] if r["bytes"] == 318]:
            rows = [(c["callee"].endswith("collect_str"), c["body"]) for c in r["calls"]]
            self.assertIn((True, "equal outside relocations"), rows)
            self.assertEqual([c for c in r["calls"] if c["body"] == "different bytes"], [])

    def test_labels_and_components(self):
        delta = self.census.build_delta(self.doc["records"], "x", "y")
        for w in delta["windows"]:
            self.assertEqual(w["component"], "orderbook")
            self.assertNotIn("dependency", w)
            self.assertIn("PriorityDequeEntry" if w["end"] - w["start"] == 318 else "PriorityKey", w["label"])

    def test_replaced_copy_entries_are_gone(self):
        ids = {w["id"] for w in byte_progress.load_registry(ROOT)["windows"]}
        self.assertFalse({"node115-dcopy-4494bf0", "node115-dcopy-518fc40"} & ids)

    def test_changed_code_is_rejected(self):
        r = self.doc["records"][0]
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
