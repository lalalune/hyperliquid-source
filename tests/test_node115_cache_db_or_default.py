import hashlib
import json
import struct
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-011-node115-cache-db-or-default"
NODE = ROOT / "artifacts/node/115/hl-node"
WANT = {0x22f3160: (0x22f3377, 16, 471), 0x29aef60: (0x29af25e, 15, 706)}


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
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()), ['README.md', 'bodies.bin', 'build.sh', 'check.py', 'offline.log', 'records.json'])
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def rows(self):
        body = (PACKET / "bodies.bin").read_bytes()
        for row in json.loads((PACKET / "records.json").read_text())["records"]:
            yield row, body[row["source_offset"]: row["source_offset"] + row["bytes"]]

    def test_windows(self):
        rows = list(self.rows())
        self.assertEqual(sorted(r["start"] for r, _ in rows), sorted(WANT))
        for row, body in rows:
            self.assertEqual(row["end"], WANT[row["start"]][0])
            self.assertEqual(len(body), row["end"] - row["start"])
            self.assertEqual(hashlib.sha256(body).hexdigest(), row["source_body_sha256"])
        shard = json.loads((ROOT / "research/byte-windows/dep-rust-std-cache-db-or-default.json").read_text())
        got = []
        pkt_ev = (PACKET / "records.json").relative_to(ROOT).as_posix()
        for w in shard["windows"]:
            orig = w
            while orig["evidence"] != pkt_ev and "prior_candidate" in orig:
                orig = orig["prior_candidate"]
            self.assertEqual(orig["evidence"], pkt_ev)
            self.assertEqual((w["start"], w["end"], w["target_body_sha256"]),
                             (orig["start"], orig["end"], orig["target_body_sha256"]))
            got.append((orig["id"], orig["prior_candidate"]["id"]))
        got.sort()
        self.assertEqual(got, sorted((f"node115-cache-db-or-default-{a:x}", f"node115-i3929-hse2-{a:x}") for a in WANT))

    @unittest.skipUnless(NODE.is_file(), "node 115 artifact not fetched")
    def test_bytes_outside_fields(self):
        for row, body in self.rows():
            start = row["start"]
            end, nfields, outside = WANT[start]
            code = read_va(NODE, start, end - start)
            self.assertEqual(hashlib.sha256(code).hexdigest(), row["target_body_sha256"])
            masked = set()
            for field in row["relocations"]:
                masked.update(range(field["offset"], field["offset"] + 4))
            self.assertEqual(len(row["relocations"]), nfields)
            self.assertEqual([i for i in range(len(code)) if i not in masked and code[i] != body[i]], [])
            self.assertEqual(len(code) - len(masked), outside)
            self.assertEqual(sum(x == y for x, y in zip(code, body)), row["raw_equal_bytes"])
            self.assertNotIn("differs", [f["result"] for f in row["relocations"]])


if __name__ == "__main__":
    unittest.main()
