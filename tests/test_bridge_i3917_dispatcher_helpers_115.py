import hashlib
import json
import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-i3917-bridge-dispatcher-helpers"
sys.path[:0] = [str(ROOT / "tools"), str(ROOT / "tests")]
from byte_progress import compare, load_registry
from elf_index import sections
from fde_extents import eh_frame_records
from replaced_rows import ReplacedRows
from verify_packets import parse_manifest, resolved

START, END = 0x3c6f090, 0x3c6f16b


class TestBridgeI3917DispatcherHelpers115(unittest.TestCase):
    def setUp(self):
        self.records = json.loads((PACKET / "records.json").read_text())["function"]
        self.body = (PACKET / "bodies.bin").read_bytes()
        image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        text = next(s for s in sections(image) if s["name"] == ".text")
        offset = text["offset"] + START - text["address"]
        self.target = image[offset:offset + END - START]
        self.fdes = {r["start"]: r["end"] for r in eh_frame_records(image)[1]}

    def test_manifest_sha256(self):
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()), ['README.md', 'bodies.bin', 'offline.log', 'probe/Cargo.lock', 'probe/Cargo.toml', 'probe/probe.rs', 'records.json', 'register.py', 'verify.py'])
        rows = parse_manifest(PACKET / "MANIFEST.sha256")
        self.assertGreaterEqual(len(rows), 9)
        for digest, rel in rows:
            path = resolved(ROOT, PACKET, rel)
            self.assertIsNotNone(path, rel)
            self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), digest, rel)

    def test_exact_fde_and_relocation_qualified_body(self):
        self.assertEqual(self.fdes.get(START), END)
        self.assertEqual(len(self.body), END - START)
        rows = self.records["relocations"]
        self.assertEqual([(r["offset"], r["kind"], r["addend"]) for r in rows], [(206, 4, -4)])
        result = compare(self.body, self.target, rows)
        self.assertTrue(result["relocation_qualified"])
        self.assertEqual(result["non_relocation_difference_offsets"], [])
        self.assertFalse(compare(self.body, self.target, [])["raw_equal"])

    def test_direct_call_and_negative_controls(self):
        row = self.records["relocations"][0]
        destination = START + row["offset"] + 4 + struct.unpack_from("<i", self.target, row["offset"])[0]
        self.assertEqual(destination, 0x4193a90)
        self.assertIn("collect_seq", row["symbol"])
        flipped = bytearray(self.body)
        flipped[0] ^= 1
        self.assertFalse(compare(bytes(flipped), self.target, self.records["relocations"])["relocation_qualified"])
        self.assertNotEqual(self.fdes.get(START + 1), END)
        self.assertTrue(all(self.records["negative_controls"].values()))

    def test_registry_window(self):
        registry = load_registry(ROOT)
        windows = [w for w in registry["windows"] if w["start"] < END and START < w["end"]]
        self.assertEqual([w["id"] for w in windows], ["node115-dcopy-3c6f090"])
        self.assertEqual((windows[0]["start"], windows[0]["end"]), (START, END))
        self.assertEqual(windows[0]["component"], "bridge")
        # A later packet may have filled the field; the row it replaced must be the one of this packet.
        ours = str(PACKET.relative_to(ROOT) / "bodies.bin")
        row = ReplacedRows(ROOT, registry).pinned(windows[0], lambda w: w["source"]["path"] == ours)
        self.assertIsNotNone(row["relocations"])


if __name__ == "__main__":
    unittest.main()
