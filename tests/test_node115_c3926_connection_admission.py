"""Offline replay of the stored connection admission bodies (RE-008 #3926) against node #115."""
import hashlib
import json
from pathlib import Path
import struct
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-008-node115-c3926-connection-admission"
NODE = ROOT / "artifacts/node/115/hl-node"


def node_bytes(start, size):
    with NODE.open("rb") as node:
        header = node.read(64)
        phoff, = struct.unpack_from("<Q", header, 32)
        entry, count = struct.unpack_from("<HH", header, 54)
        for i in range(count):
            node.seek(phoff+i*entry)
            kind, _, offset, va, _, filled, *_ = struct.unpack("<IIQQQQQQ", node.read(56))
            if kind == 1 and va <= start and start+size <= va+filled:
                node.seek(offset+start-va)
                return node.read(size)
    raise AssertionError("address is not mapped")


class ConnectionAdmission(unittest.TestCase):
    def setUp(self):
        self.packet = json.loads((PACKET / "records.json").read_text())
        self.code = bytes.fromhex((PACKET / "rebuilt.hex").read_text())

    def test_placed_bodies_equal_node(self):
        self.assertEqual([(r["start"], r["end"]) for r in self.packet["records"]],
                         [(0x29f7280, 0x29f7780), (0x29f7780, 0x29f7c0e)])
        for r in self.packet["records"]:
            size = r["end"]-r["start"]
            body = bytearray(self.code[r["source_offset"]:r["source_offset"]+size])
            for field, site in zip(r["relocations"], r["sites"], strict=True):
                at = field["offset"]
                self.assertEqual(body[at:at+4], bytes(4))
                struct.pack_into("<i", body, at, site["destination"]+field["addend"]-r["start"]-at)
            actual = node_bytes(r["start"], size)
            self.assertEqual(bytes(body), actual)
            self.assertEqual(hashlib.sha256(actual).hexdigest(), r["target_body_sha256"])

    def test_registered_windows(self):
        shard = json.loads((ROOT / "research/byte-windows/consensus-3926-dec24.json").read_text())
        rows = {w["start"]: w for w in shard["windows"]}
        for r in self.packet["records"]:
            row = rows[r["start"]]
            self.assertEqual((row["end"], row["target_body_sha256"], row.get("prior_candidate", row)["source"]["body_sha256"]),
                             (r["end"], r["target_body_sha256"], r["source_body_sha256"]))

    def test_sources_and_controls(self):
        for name, digest in self.packet["source_sha256"].items():
            self.assertEqual(hashlib.sha256((PACKET / "source" / name).read_bytes()).hexdigest(), digest)
        self.assertEqual(self.packet["controls"]["loopback test in place"]["sizes"], [1162, 1276])


if __name__ == "__main__":
    unittest.main()
