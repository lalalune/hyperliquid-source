"""Replay of the Spot slab entry reader and its compilation evidence."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-i11389-spot-slab-entry"
SHARD = ROOT / "research/byte-windows/dep-spot-slab-entry.json"
TARGET = ROOT / "artifacts/node/115/hl-node"


class SpotSlabEntry(unittest.TestCase):
    def test_manifest(self):
        files = {p.name for p in PACKET.iterdir() if p.is_file()} - {"MANIFEST.sha256"}
        rows = [line.split() for line in (PACKET / "MANIFEST.sha256").read_text().splitlines()]
        self.assertEqual(files, {name for _, name in rows})
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-i11389-spot-slab-entry/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['Cargo.lock', 'Cargo.toml', 'README.md', 'bodies.bin', 'entry.rs', 'offline.log', 'records.json', 'verify.py'])
        for sha, name in rows:
            self.assertEqual(sha, hashlib.sha256((PACKET / name).read_bytes()).hexdigest())

    def test_whole_unlinked_function(self):
        record, = json.loads((PACKET / "records.json").read_bytes())["records"]
        row, = json.loads(SHARD.read_bytes())["windows"]
        candidate = row.get("prior_candidate") or row
        body = (PACKET / "bodies.bin").read_bytes()
        self.assertEqual((row["start"], row["end"]), (0x4219A10, 0x4219D8D))
        self.assertEqual((record["start"], record["end"]), (row["start"], row["end"]))
        self.assertEqual(row["dependency"], "vendored-crates")
        self.assertEqual(row["component"], "foundation")
        self.assertEqual(record["target_body_sha256"], row["target_body_sha256"])
        self.assertEqual(len(body), 893)
        self.assertEqual(record["source_offset"], candidate["source"]["offset"])
        self.assertEqual(record["source_length"], candidate["source"]["length"])
        self.assertEqual(hashlib.sha256(body).hexdigest(), candidate["source"]["body_sha256"])
        self.assertEqual(record["source_body_sha256"], candidate["source"]["body_sha256"])
        self.assertEqual(record["raw_equal_bytes"], 788)
        self.assertEqual(record["non_relocation_bytes"], 785)
        self.assertEqual(len(record["relocations"]), 27)
        self.assertEqual(len(json.loads((PACKET / "records.json").read_bytes())["field_names"]), 20)
        self.assertEqual([sum(r["kind"] == k for r in record["relocations"]) for k in (2, 4, 9)],
                         [8, 11, 8])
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
        self.assertIn("NEGATIVE no_error_drop 893 bytes, rejected", log)
        self.assertIn("Non-relocation difference at +873", log)
        self.assertIn("NEGATIVE narrow 893 bytes, rejected", log)
        self.assertIn("NEGATIVE export_single 890 bytes, rejected", log)
        self.assertIn("8 code mutations", log)
        self.assertEqual(log.count("Unwind equal"), 2)

    @unittest.skipUnless(TARGET.is_file(), "node #115 absent")
    def test_replay(self):
        proc = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py")], cwd=ROOT,
                              capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        out = proc.stdout
        self.assertIn("785 non-relocation bytes equal", out)
        self.assertIn("27 changed displacements rejected", out)
        self.assertIn("20 field names verified", out)


if __name__ == "__main__":
    unittest.main()
