import hashlib
import json
import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-i3917-bridge-request-dispatcher"
sys.path.insert(0, str(ROOT / "tools"))

from byte_progress import load_registry
from elf_index import sections
from verify_packets import parse_manifest, resolved

START, END = 0x4526230, 0x4526e40
TABLE, TABLE_END = 0x7d3708, 0x7d3728


def image_slice(name, start, end):
    image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
    sec = [s for s in sections(image) if s["name"] == name][0]
    off = sec["offset"] + start - sec["address"]
    return image[off:off + end - start]


def place(body, rows, start):
    out = bytearray(body)
    for r in rows:
        struct.pack_into("<i", out, r["offset"], int(r["destination"], 16) + r["addend"] - (start + r["offset"]))
    return bytes(out)


class TestBridgeI3917RequestDispatcher115(unittest.TestCase):
    def setUp(self):
        self.records = json.loads((PACKET / "records.json").read_text(encoding='utf-8'))

    def test_manifest_sha256(self):
        rows = parse_manifest(PACKET / "MANIFEST.sha256")
        self.assertGreaterEqual(len(rows), 15)
        for digest, rel in rows:
            path = resolved(ROOT, PACKET, rel)
            self.assertIsNotNone(path, rel)
            self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), digest, rel)

    def test_object_equal_outside_relocations(self):
        body = (PACKET / "dispatcher.o.bin").read_bytes()
        target = image_slice(".text", START, END)
        rows = self.records["function"]["relocations"]
        self.assertEqual(len(rows), 59)
        mask = {i for r in rows for i in range(r["offset"], r["offset"] + 4)}
        self.assertEqual(len(body), len(target))
        self.assertEqual([i for i in range(len(body)) if i not in mask and body[i] != target[i]], [])

    def test_placement_reproduces_function_and_jump_table(self):
        body = (PACKET / "dispatcher.o.bin").read_bytes()
        placed = place(body, self.records["function"]["relocations"], START)
        self.assertEqual(placed, image_slice(".text", START, END))
        self.assertEqual((PACKET / "dispatcher.placed.bin").read_bytes(), placed)
        table = place((PACKET / "jumptable.o.bin").read_bytes(), self.records["jump_table"]["relocations"], TABLE)
        self.assertEqual(table, image_slice(".rodata", TABLE, TABLE_END))

    def test_negative_control_differs(self):
        control = self.records["negative_control"]
        self.assertEqual(control["length"], END - START)
        self.assertGreater(control["differing_bytes"], 0)

    def test_registry_window(self):
        windows = [w for w in load_registry(ROOT)["windows"] if w["start"] < END and START < w["end"]]
        self.assertEqual([w["id"] for w in windows], ["node115-i3917-bridge-request-dispatcher-4526230"])
        self.assertEqual((windows[0]["start"], windows[0]["end"]), (START, END))
        self.assertEqual(windows[0]["component"], "bridge")


if __name__ == "__main__":
    unittest.main()
