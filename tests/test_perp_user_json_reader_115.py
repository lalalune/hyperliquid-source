"""Replay of the perpetual UserState reader and its compilation evidence."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-node115-perp-user-json-reader"
SHARD = ROOT / "research/byte-windows/dep-perp-user-json-reader.json"
TARGET = ROOT / "artifacts/node/115/hl-node"


class PerpUserReader(unittest.TestCase):
    def test_manifest(self):
        files = {p.name for p in PACKET.iterdir() if p.is_file()} - {"MANIFEST.sha256"}
        rows = [line.split() for line in (PACKET / "MANIFEST.sha256").read_text().splitlines()]
        self.assertEqual(files, {name for _, name in rows})
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-node115-perp-user-json-reader/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['Cargo.lock', 'README.md', 'bodies.bin', 'context.py', 'linux.json', 'linux.log', 'offline.log', 'prepare.py', 'reader.rs', 'records.json', 'verify.py'])
        for sha, name in rows:
            self.assertEqual(sha, hashlib.sha256((PACKET / name).read_bytes()).hexdigest())

    def test_whole_unlinked_function(self):
        record, = json.loads((PACKET / "records.json").read_bytes())["records"]
        row, = json.loads(SHARD.read_bytes())["windows"]
        candidate = row.get("prior_candidate") or row
        body = (PACKET / "bodies.bin").read_bytes()
        self.assertEqual((row["start"], row["end"]), (0x40BCB50, 0x40BE894))
        self.assertEqual((record["start"], record["end"]), (row["start"], row["end"]))
        self.assertEqual(row["dependency"], "vendored-crates")
        self.assertEqual(row["component"], "foundation")
        self.assertEqual(record["target_body_sha256"], row["target_body_sha256"])
        self.assertEqual(len(body), 7492)
        self.assertEqual(hashlib.sha256(body).hexdigest(), candidate["source"]["body_sha256"])
        self.assertEqual(record["source_body_sha256"], candidate["source"]["body_sha256"])
        self.assertEqual(record["raw_equal_bytes"], 7091)
        self.assertEqual(record["non_relocation_bytes"], 7072)
        self.assertEqual(len(record["relocations"]), 105)
        self.assertEqual(record["destinations"][3]["jump_table_entries"], 50)
        self.assertEqual([sum(r["kind"] == k for r in record["relocations"]) for k in (2, 4, 9)],
                         [26, 62, 17])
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
        self.assertIn("NEGATIVE neg_time 7403 bytes", log)
        self.assertIn("NEGATIVE neg_daily 7462 bytes", log)
        self.assertIn("NEGATIVE neg_positions non-relocation differences", log)
        self.assertIn("SELF-TEST OK: 8 bit controls", log)
        self.assertEqual(log.count("Unwind comparison equal"), 2)
        self.assertIn("Location +0x1b4d read.rs target 570:9 probe 597:9", log)

    @unittest.skipUnless(TARGET.is_file(), "node #115 absent")
    def test_replay(self):
        proc = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py")], cwd=ROOT,
                              capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        out = proc.stdout
        self.assertIn("7072 non-relocation bytes equal", out)
        self.assertIn("NEGATIVE relocation shifted by one byte rejected", out)
        self.assertIn("50 switch targets and both epoch defaults confirmed", out)


if __name__ == "__main__":
    unittest.main()
