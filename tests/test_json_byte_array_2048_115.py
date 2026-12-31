"""Replay of the 2048-byte JSON array reader and its compilation evidence."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-node115-json-byte-array-2048"
SHARD = ROOT / "research/byte-windows/dep-json-byte-array-2048.json"
TARGET = ROOT / "artifacts/node/115/hl-node"


class JsonByteArray2048(unittest.TestCase):
    def test_manifest(self):
        files = {
            p.relative_to(PACKET).as_posix()
            for p in PACKET.rglob("*")
            if p.is_file() and p.name != "MANIFEST.sha256"
        }
        rows = [line.split() for line in (PACKET / "MANIFEST.sha256").read_text().splitlines()]
        self.assertEqual(files, {name for _, name in rows})
        for sha, name in rows:
            self.assertEqual(sha, hashlib.sha256((PACKET / name).read_bytes()).hexdigest())

    def test_whole_unlinked_function(self):
        record, = json.loads((PACKET / "records.json").read_bytes())["records"]
        row, = json.loads(SHARD.read_bytes())["windows"]
        candidate = row.get("prior_candidate") or row
        body = (PACKET / "bodies.bin").read_bytes()
        self.assertEqual((row["start"], row["end"]), (0x3FD2880, 0x3FD2CC1))
        self.assertEqual((record["start"], record["end"]), (row["start"], row["end"]))
        self.assertEqual(row["component"], "foundation")
        self.assertEqual(row["dependency"], "vendored-crates")
        self.assertEqual(record["target_body_sha256"], row["target_body_sha256"])
        self.assertEqual(len(body), 1089)
        self.assertEqual(hashlib.sha256(body).hexdigest(), candidate["source"]["body_sha256"])
        self.assertEqual(record["source_body_sha256"], candidate["source"]["body_sha256"])
        self.assertEqual(record["raw_equal_bytes"], 953)
        self.assertEqual(record["non_relocation_bytes"], 949)
        self.assertEqual(len(record["relocations"]), 35)
        self.assertEqual(
            [sum(r["kind"] == k for r in record["relocations"]) for k in (2, 4, 9)],
            [7, 16, 12],
        )
        last = 0
        for rel in record["relocations"]:
            p = rel["offset"]
            self.assertGreaterEqual(p, last)
            self.assertEqual((rel["width"], rel["addend"]), (4, -4))
            self.assertEqual(body[p : p + 4], bytes(4))
            last = p + 4

    def test_recorded_controls(self):
        log = (PACKET / "offline.log").read_text()
        self.assertEqual(log.count("matches the saved record"), 2)
        self.assertEqual(log.count("Unwind comparison equal"), 2)
        self.assertIn("NEGATIVE neg_width", log)
        self.assertIn("NEGATIVE neg_one_error_drop", log)
        self.assertIn("NEGATIVE neg_cgu16", log)
        self.assertIn("SELF-TEST OK: 8 bit controls", log)
        self.assertIn("Location +0x3d2 read.rs target 570:9 probe 570:9", log)
        self.assertIn("Location +0x3df de.rs target 1750:17 probe 1750:17", log)
        self.assertIn("Location +0x3ec de.rs target 1750:17 probe 1750:17", log)

    @unittest.skipUnless(TARGET.is_file(), "node #115 absent")
    def test_replay(self):
        proc = subprocess.run(
            [sys.executable, "-B", str(PACKET / "verify.py")],
            cwd=ROOT,
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        out = proc.stdout
        self.assertIn("949 non-relocation bytes equal", out)
        self.assertIn("NEGATIVE relocation shifted by one byte rejected", out)
        self.assertIn("LtHash/RawHash callers, ByteArrayVisitor<2048> vtable, and 3 panic locations passed", out)


if __name__ == "__main__":
    unittest.main()
