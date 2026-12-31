"""Replay of the compact update_class entry and its compilation evidence."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-node115-update-class-entry"
SHARD = ROOT / "research/byte-windows/dep-update-class-entry.json"
TARGET = ROOT / "artifacts/node/115/hl-node"


class UpdateClassEntry(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-node115-update-class-entry/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['Cargo.lock', 'Cargo.toml', 'README.md', 'bodies.bin', 'main.rs', 'offline.log', 'records.json', 'verify.py'])
        files = {p.name for p in PACKET.iterdir() if p.is_file()} - {"MANIFEST.sha256"}
        rows = [line.split() for line in (PACKET / "MANIFEST.sha256").read_text().splitlines()]
        self.assertEqual(files, {name for _, name in rows})
        for sha, name in rows:
            self.assertEqual(sha, hashlib.sha256((PACKET / name).read_bytes()).hexdigest())

    def test_whole_unlinked_function(self):
        record, = json.loads((PACKET / "records.json").read_bytes())["records"]
        row, = json.loads(SHARD.read_bytes())["windows"]
        candidate = row.get("prior_candidate") or row
        body = (PACKET / "bodies.bin").read_bytes()
        self.assertEqual((row["start"], row["end"]), (0x50983D0, 0x50985F0))
        self.assertEqual((record["start"], record["end"]), (row["start"], row["end"]))
        self.assertEqual(row["dependency"], "vendored-crates")
        self.assertEqual(row["component"], "foundation")
        self.assertEqual(record["target_body_sha256"], row["target_body_sha256"])
        self.assertEqual(len(body), 544)
        self.assertEqual((record["source_offset"], record["source_length"]), (0, 544))
        self.assertEqual((candidate["source"]["offset"], candidate["source"]["length"]), (0, 544))
        self.assertEqual(hashlib.sha256(body).hexdigest(), candidate["source"]["body_sha256"])
        self.assertEqual(record["source_body_sha256"], candidate["source"]["body_sha256"])
        self.assertEqual(record["raw_equal_bytes"], 502)
        self.assertEqual(record["non_relocation_bytes"], 492)
        self.assertEqual(len(record["relocations"]), 13)
        self.assertEqual((record["caller"], record["key"]), (0x51CCD0F, "update_class"))
        self.assertEqual([sum(r["kind"] == k for r in record["relocations"]) for k in (2, 4, 9)],
                         [4, 8, 1])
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
        self.assertIn("NEGATIVE wrong_length 544 bytes", log)
        self.assertIn("NEGATIVE wrong_label 544 bytes", log)
        self.assertIn("492 code mutations", log)
        self.assertEqual(log.count("Unwind equal"), 2)

    @unittest.skipUnless(TARGET.is_file(), "node #115 absent")
    def test_replay(self):
        proc = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py")], cwd=ROOT,
                              capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        out = proc.stdout
        self.assertIn("492 non-relocation bytes equal", out)
        self.assertIn("13 changed displacements rejected", out)
        self.assertIn("update_class caller verified", out)


if __name__ == "__main__":
    unittest.main()
