"""Replay of the pretty number pairs and its compilation evidence."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-node115-pretty-number-pairs"
SHARD = ROOT / "research/byte-windows/dep-pretty-number-pairs.json"
TARGET = ROOT / "artifacts/node/115/hl-node"


class PrettyNumberPairs(unittest.TestCase):
    def test_manifest(self):
        files = {p.name for p in PACKET.iterdir() if p.is_file()} - {"MANIFEST.sha256"}
        rows = [line.split() for line in (PACKET / "MANIFEST.sha256").read_text().splitlines()]
        self.assertEqual(files, {name for _, name in rows})
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-node115-pretty-number-pairs/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['Cargo.lock', 'Cargo.toml', 'README.md', 'bodies.bin', 'main.rs', 'offline.log', 'records.json', 'verify.py'])
        for sha, name in rows:
            self.assertEqual(sha, hashlib.sha256((PACKET / name).read_bytes()).hexdigest())

    def test_distinct_array_and_writer_pairs(self):
        records = json.loads((PACKET / "records.json").read_bytes())["records"]
        rows = json.loads(SHARD.read_bytes())["windows"]
        body = (PACKET / "bodies.bin").read_bytes()
        expected = [(0x22F7460, 0x2CACA90), (0x22F7ED0, 0x2E06970), (0x22F8440, 0x25FBA40)]
        self.assertEqual(len(body), 1071)
        self.assertEqual(len(rows), 3)
        self.assertEqual(len(records), 3)
        for row, r, (va, writer) in zip(rows, records, expected):
            self.assertEqual((row["start"], row["end"]), (va, va + 749))
            self.assertEqual((r["start"], r["end"]), (va, va + 749))
            self.assertEqual(r["target_body_sha256"], row["target_body_sha256"])
            self.assertEqual((r["raw_equal_bytes"], r["non_relocation_bytes"]), (695, 685))
            self.assertEqual(r["helper"]["start"], writer)
            self.assertEqual([x["target_va"] for x in r["relocations"] if x["offset"] in (216, 422)],
                             [writer, writer])
            for entry, code, fields in ((r, body[:749], 16), (r["helper"], body[749:], 7)):
                self.assertEqual(len(entry["relocations"]), fields)
                self.assertEqual(entry["source_body_sha256"], hashlib.sha256(code).hexdigest())
                for rel in entry["relocations"]:
                    self.assertEqual((rel["width"], rel["addend"]), (4, -4))
                    self.assertEqual(code[rel["offset"]:rel["offset"] + 4], bytes(4))

    def test_controls(self):
        text = (PACKET / "offline.log").read_text()
        self.assertEqual(text.count("Offline build matches"), 2)
        for label in ("NEGATIVE plain", "NEGATIVE narrow", "6 incorrect writer assignments rejected"):
            self.assertIn(label, text)

    @unittest.skipUnless(TARGET.is_file(), "node #115 absent")
    def test_replay(self):
        subprocess.run([sys.executable, "-B", str(PACKET / "verify.py")], cwd=ROOT, check=True)


if __name__ == "__main__":
    unittest.main()
