"""Offline replay of the stored connection task poll (RE-008 #3926) against node #115."""
import hashlib
import json
from pathlib import Path
import struct
import unittest

from tests.test_node115_c3926_connection_admission import node_bytes

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-008-node115-c3926-connection-task"
START, SIZE = 0x2af9c10, 1327


class ConnectionTask(unittest.TestCase):
    def setUp(self):
        self.packet = json.loads((PACKET / "records.json").read_text())
        self.record, = self.packet["records"]
        self.code = bytes.fromhex((PACKET / "rebuilt.hex").read_text())

    def test_placed_body_equals_node(self):
        self.assertEqual((self.record["start"], self.record["end"], len(self.code)), (START, START+SIZE, SIZE))
        body = bytearray(self.code)
        for field, site in zip(self.record["relocations"], self.record["sites"], strict=True):
            at = field["offset"]
            self.assertEqual(body[at:at+4], bytes(4))
            struct.pack_into("<i", body, at, site["destination"]+field["addend"]-START-at)
        self.assertEqual(bytes(body), node_bytes(START, SIZE))

    def test_label_and_state_table(self):
        label = bytes.fromhex(self.packet["label"])
        self.assertEqual(label, b"\x1bconsensus connection bytes \xc0\x01:\xc0\x00")
        self.assertEqual(node_bytes(0x43e0ca, len(label)), label)
        table = struct.unpack("<4i", node_bytes(0x604374, 16))
        self.assertEqual([0x604374+x-START for x in table], self.packet["states"])

    def test_registered_window(self):
        shard = json.loads((ROOT / "research/byte-windows/consensus-3926-dec24.json").read_text())
        row, = [w for w in shard["windows"] if w["start"] == START]
        orig = row
        while "prior_candidate" in orig:
            orig = orig["prior_candidate"]
        self.assertEqual((row["end"], row["target_body_sha256"], orig["source"]["body_sha256"]),
                         (START+SIZE, self.record["target_body_sha256"], self.record["source_body_sha256"]))

    def test_sources(self):
        for name, digest in self.packet["source_sha256"].items():
            self.assertEqual(hashlib.sha256((PACKET / "source" / name).read_bytes()).hexdigest(), digest)


if __name__ == "__main__":
    unittest.main()
