import hashlib
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-012-node115-computed-ips-collect"
SHARD = ROOT / "research/byte-windows/node-runtime-computed-ips-collect.json"


class ComputedIpsCollect(unittest.TestCase):
    def test_manifest(self):
        self.assertEqual({line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()}, {'README.md', 'bindings.json', 'offline.log', 'operands.json', 'probe/Cargo.lock', 'probe/Cargo.toml', 'probe/src/lib.rs', 'rebuilt.hex', 'register.py', 'verify.py'})
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_record(self):
        proof = json.loads((PACKET / "bindings.json").read_text())
        rebuilt = bytes.fromhex((PACKET / "rebuilt.hex").read_text().strip())
        want = [(0x5B95F50, 420, 392, 7), (0x5AB7C60, 512, 436, 19)]
        self.assertEqual(len(proof["records"]), 2)
        offset = 0
        for record, (start, size, equal, relocs) in zip(proof["records"], want):
            self.assertEqual((record["start"], record["end"]), (start, start + size))
            self.assertEqual(record["source_offset"], offset)
            self.assertTrue(record["comparison"]["relocation_qualified"])
            self.assertEqual(record["comparison"]["equal_non_relocation_bytes"], equal)
            self.assertEqual(len(record["relocations"]), relocs)
            body = rebuilt[offset:offset + size]
            self.assertEqual(hashlib.sha256(body).hexdigest(), record["source_body_sha256"])
            target = bytes.fromhex(record["target_hex"])
            masked = {r["offset"] + i for r in record["relocations"] for i in range(4)}
            self.assertEqual([i for i in range(size) if i not in masked and body[i] != target[i]], [])
            offset += size

    def test_window(self):
        collect, nxt = json.loads(SHARD.read_text())["windows"]
        self.assertEqual((collect["component"], collect["dependency"]), ("node-runtime", "rust-alloc"))
        self.assertEqual((nxt["component"], nxt["dependency"]), ("node-runtime", "rust-core"))
        self.assertEqual((nxt["start"], nxt["end"]), (0x5AB7C60, 0x5AB7C60 + 512))
        index = json.loads((ROOT / "research/byte-windows.json").read_text())
        self.assertIn("research/byte-windows/node-runtime-computed-ips-collect.json", index["shards"])

    def test_log(self):
        log = (PACKET / "offline.log").read_text()
        self.assertIn("392 / 392 outside 7 operands", log)
        self.assertIn("436 / 436 outside 19 operands", log)
        self.assertIn("two builds agree", log)
        self.assertTrue(log.rstrip().endswith("rc=0"))


if __name__ == "__main__":
    unittest.main()
