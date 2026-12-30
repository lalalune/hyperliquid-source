"""Replay of the address-set reader and its compilation evidence."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-node115-json-address-set"
SHARD = ROOT / "research/byte-windows/dep-json-address-set.json"
TARGET = ROOT / "artifacts/node/115/hl-node"


class JsonAddressSet(unittest.TestCase):
    def test_manifest(self):
        files = {p.name for p in PACKET.iterdir() if p.is_file()} - {"MANIFEST.sha256"}
        rows = [line.split() for line in (PACKET / "MANIFEST.sha256").read_text().splitlines()]
        self.assertEqual(files, {name for _, name in rows})
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'address.rs', 'bodies.bin', 'context.py', 'linux.json', 'linux.log', 'offline.log', 'records.json', 'verify.py'])
        for sha, name in rows:
            self.assertEqual(sha, hashlib.sha256((PACKET / name).read_bytes()).hexdigest())

    def test_whole_unlinked_function(self):
        record, = json.loads((PACKET / "records.json").read_bytes())["records"]
        row, = json.loads(SHARD.read_bytes())["windows"]
        candidate = row.get("prior_candidate") or row
        body = (PACKET / "bodies.bin").read_bytes()
        self.assertEqual((row["start"], row["end"]), (0x3FBF8D0, 0x3FBFD3D))
        self.assertEqual((record["start"], record["end"]), (row["start"], row["end"]))
        self.assertEqual(row["dependency"], "vendored-crates")
        self.assertEqual(record["target_body_sha256"], row["target_body_sha256"])
        self.assertEqual(len(body), 1133)
        self.assertEqual(hashlib.sha256(body).hexdigest(), candidate["source"]["body_sha256"])
        self.assertEqual(record["source_body_sha256"], candidate["source"]["body_sha256"])
        self.assertEqual(record["raw_equal_bytes"], 1023)
        self.assertEqual(record["non_relocation_bytes"], 1021)
        self.assertEqual(len(record["relocations"]), 28)
        last = 0
        for rel in record["relocations"]:
            p = rel["offset"]
            self.assertGreaterEqual(p, last)
            self.assertEqual((rel["width"], rel["addend"]), (4, -4))
            self.assertEqual(body[p:p+4], bytes(4))
            last = p + 4

    def test_recorded_controls(self):
        log = (PACKET / "offline.log").read_text()
        self.assertEqual(log.count("matches the saved record"), 2)
        self.assertIn("NEGATIVE neg_width", log)
        self.assertIn("NEGATIVE neg_wrapper", log)
        self.assertIn("SELF-TEST OK: 8 bit controls", log)
        self.assertIn("Location +0x3ea read.rs target 570:9 probe 597:9", log)

    @unittest.skipUnless(TARGET.is_file(), "node #115 absent")
    def test_replay(self):
        out = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py")], cwd=ROOT,
                             capture_output=True, text=True, check=True).stdout
        self.assertIn("1021 non-relocation bytes equal", out)
        self.assertIn("NEGATIVE relocation shifted by one byte rejected", out)
        self.assertIn("20> check passed", out)


if __name__ == "__main__":
    unittest.main()
