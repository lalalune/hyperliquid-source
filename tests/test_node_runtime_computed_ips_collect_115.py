import hashlib
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-012-node115-computed-ips-collect"
SHARD = ROOT / "research/byte-windows/node-runtime-computed-ips-collect.json"


class ComputedIpsCollect(unittest.TestCase):
    def test_manifest(self):
        for line in (PACKET / "MANIFEST.sha256").read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_record(self):
        proof = json.loads((PACKET / "bindings.json").read_text())
        (record,) = proof["records"]
        self.assertEqual((record["start"], record["end"]), (0x5B95F50, 0x5B95F50 + 420))
        self.assertTrue(record["comparison"]["relocation_qualified"])
        self.assertEqual(record["comparison"]["equal_non_relocation_bytes"], 392)
        self.assertEqual(len(record["relocations"]), 7)
        rebuilt = bytes.fromhex((PACKET / "rebuilt.hex").read_text().strip())
        self.assertEqual(hashlib.sha256(rebuilt).hexdigest(), record["source_body_sha256"])
        target = bytes.fromhex(record["target_hex"])
        masked = {r["offset"] + i for r in record["relocations"] for i in range(4)}
        self.assertEqual([i for i in range(420) if i not in masked and rebuilt[i] != target[i]], [])

    def test_window(self):
        (window,) = json.loads(SHARD.read_text())["windows"]
        self.assertEqual(window["component"], "node-runtime")
        self.assertEqual(window["dependency"], "rust-alloc")
        index = json.loads((ROOT / "research/byte-windows.json").read_text())
        self.assertIn("research/byte-windows/node-runtime-computed-ips-collect.json", index["shards"])

    def test_log(self):
        log = (PACKET / "offline.log").read_text()
        self.assertIn("392 / 392 outside 7 operands", log)
        self.assertIn("two builds agree", log)
        self.assertTrue(log.rstrip().endswith("rc=0"))


if __name__ == "__main__":
    unittest.main()
