"""Replay of the flattened compact log writer and its compilation evidence."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-node115-flat-log"
SHARD = ROOT / "research/byte-windows/dep-flat-log.json"
TARGET = ROOT / "artifacts/node/115/hl-node"


class FlatLogWriter(unittest.TestCase):
    def test_manifest(self):
        files = {p.name for p in PACKET.iterdir() if p.is_file()} - {"MANIFEST.sha256"}
        rows = [line.split() for line in (PACKET / "MANIFEST.sha256").read_text().splitlines()]
        self.assertEqual(files, {name for _, name in rows})
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-node115-flat-log/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['Cargo.lock', 'Cargo.toml', 'README.md', 'bodies.bin', 'main.rs', 'offline.log', 'records.json', 'verify.py'])
        for sha, name in rows:
            self.assertEqual(sha, hashlib.sha256((PACKET / name).read_bytes()).hexdigest())

    def test_whole_unlinked_function(self):
        record, = json.loads((PACKET / "records.json").read_bytes())["records"]
        row, = json.loads(SHARD.read_bytes())["windows"]
        candidate = row.get("prior_candidate") or row
        body = (PACKET / "bodies.bin").read_bytes()
        self.assertEqual((row["start"], row["end"]), (0x50B4120, 0x50B423B))
        self.assertEqual((record["start"], record["end"]), (row["start"], row["end"]))
        self.assertEqual(row["dependency"], "vendored-crates")
        self.assertEqual(row["component"], "foundation")
        self.assertEqual(record["target_body_sha256"], row["target_body_sha256"])
        self.assertEqual(len(body), 283)
        self.assertEqual((record["source_offset"], record["source_length"]), (0, 283))
        self.assertEqual((candidate["source"]["offset"], candidate["source"]["length"]), (0, 283))
        self.assertEqual(hashlib.sha256(body).hexdigest(), candidate["source"]["body_sha256"])
        self.assertEqual(record["source_body_sha256"], candidate["source"]["body_sha256"])
        self.assertEqual(record["raw_equal_bytes"], 245)
        self.assertEqual(record["non_relocation_bytes"], 243)
        self.assertEqual(len(record["relocations"]), 10)
        self.assertEqual(record["calls"], [0x5084770, 0x50847D5])
        self.assertEqual(record["keys"], ["address", "topics", "data"])
        self.assertEqual([sum(r["kind"] == k for r in record["relocations"]) for k in (2, 4, 9)],
                         [4, 5, 1])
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
        self.assertIn("NEGATIVE wrong_length 283 bytes", log)
        self.assertIn("NEGATIVE wrong_key 283 bytes", log)
        self.assertIn("243 code mutations", log)
        self.assertEqual(log.count("Unwind equal"), 2)

    @unittest.skipUnless(TARGET.is_file(), "node #115 absent")
    def test_replay(self):
        proc = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py")], cwd=ROOT,
                              capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        out = proc.stdout
        self.assertIn("243 non-relocation bytes equal", out)
        self.assertIn("10 changed displacements rejected", out)
        self.assertIn("two log calls verified", out)


if __name__ == "__main__":
    unittest.main()
