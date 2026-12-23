import hashlib
import json
import struct
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-011-node115-cache-db-or-default"
NODE = ROOT / "artifacts/node/115/hl-node"
START, END = 0x29aef60, 0x29af25e


def read_va(path, va, size):
    data = path.read_bytes()
    phoff, = struct.unpack_from("<Q", data, 0x20)
    phentsize, phnum = struct.unpack_from("<HH", data, 0x36)
    for i in range(phnum):
        kind, _, off, vaddr, _, filesz = struct.unpack_from("<IIQQQQ", data, phoff + i * phentsize)
        if kind == 1 and vaddr <= va and va + size <= vaddr + filesz:
            return data[off + va - vaddr: off + va - vaddr + size]
    raise AssertionError("address not loaded")


class Node115CacheDbOrDefault(unittest.TestCase):
    def test_manifest(self):
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_window(self):
        body = (PACKET / "bodies.bin").read_bytes()
        row = json.loads((PACKET / "records.json").read_text())["records"][0]
        self.assertEqual((row["start"], row["end"], len(body)), (START, END, END - START))
        self.assertEqual(hashlib.sha256(body).hexdigest(), row["source_body_sha256"])
        shard = json.loads((ROOT / "research/byte-windows/dep-rust-std-cache-db-or-default.json").read_text())
        ids = [w["id"] for w in shard["windows"]]
        self.assertEqual(ids, ["node115-cache-db-or-default-29aef60"])
        self.assertEqual(shard["windows"][0]["prior_candidate"]["id"], "node115-i3929-hse2-29aef60")

    @unittest.skipUnless(NODE.is_file(), "node 115 artifact not fetched")
    def test_bytes_outside_fields(self):
        body = (PACKET / "bodies.bin").read_bytes()
        row = json.loads((PACKET / "records.json").read_text())["records"][0]
        code = read_va(NODE, START, END - START)
        self.assertEqual(hashlib.sha256(code).hexdigest(), row["target_body_sha256"])
        masked = set()
        for field in row["relocations"]:
            masked.update(range(field["offset"], field["offset"] + 4))
        self.assertEqual(len(row["relocations"]), 15)
        diff = [i for i in range(len(code)) if i not in masked and code[i] != body[i]]
        self.assertEqual(diff, [])
        self.assertEqual(len(code) - len(masked), 706)
        self.assertEqual(sum(a == b for a, b in zip(code, body)), row["raw_equal_bytes"])


if __name__ == "__main__":
    unittest.main()
