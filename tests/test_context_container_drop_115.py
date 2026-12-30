"""Replay of the context container destructor and its compilation evidence."""
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-node115-context-container-drop"
SHARD = ROOT / "research/byte-windows/dep-context-container-drop.json"
TARGET = ROOT / "artifacts/node/115/hl-node"


class ContextContainerDrop(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-node115-context-container-drop/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'alloc.rs', 'bodies.bin', 'main.rs', 'model.rs', 'offline.log', 'placed.bin', 'records.json', 'verify.py'])
        files = {p.name for p in PACKET.iterdir() if p.is_file()} - {"MANIFEST.sha256"}
        rows = [line.split() for line in (PACKET / "MANIFEST.sha256").read_text().splitlines()]
        self.assertEqual(files, {name for _, name in rows})
        for sha, name in rows:
            self.assertEqual(sha, hashlib.sha256((PACKET / name).read_bytes()).hexdigest())

    def test_placed_and_original(self):
        rec, = json.loads((PACKET / "records.json").read_bytes())["records"]
        row, = json.loads(SHARD.read_bytes())["windows"]
        placed = (PACKET / "placed.bin").read_bytes()
        obj = bytearray((PACKET / "bodies.bin").read_bytes())
        self.assertEqual((len(placed), len(obj)), (454, 454))
        self.assertEqual((row["start"], row["end"]), (0x563A360, 0x563A526))
        self.assertEqual((rec["start"], rec["end"]), (row["start"], row["end"]))
        self.assertEqual((row["component"], row["dependency"]), ("foundation", "rust-core"))
        self.assertEqual(row["source"]["path"], str((PACKET / "placed.bin").relative_to(ROOT)))
        self.assertEqual((row["source"]["offset"], row["source"]["length"]), (0, 454))
        self.assertEqual((rec["source_offset"], rec["source_length"]), (0, 454))
        self.assertEqual(row["source"]["body_sha256"], row["target_body_sha256"])
        self.assertEqual(row["source"]["body_sha256"], rec["source_body_sha256"])
        self.assertEqual(rec["target_body_sha256"], hashlib.sha256(placed).hexdigest())
        self.assertEqual(rec["unlinked_sha256"], hashlib.sha256(obj).hexdigest())
        self.assertEqual(rec["callers"], [0x547F524, 0x547F9C7])
        self.assertEqual(rec["personality"], "rust_eh_personality")
        self.assertTrue(rec["cie"] and rec["cfa"] and rec["lsda"])
        self.assertEqual(len(rec["sites"]), 9)
        self.assertEqual(rec["unlinked_raw_equal_bytes"], sum(x == y for x, y in zip(obj, placed)))
        self.assertEqual(rec["unlinked_raw_equal_bytes"], 388)
        self.assertEqual(rec["non_relocation_bytes"], 370)
        self.assertEqual(rec["raw_equal_bytes"], 454)
        self.assertEqual(len(rec["relocations"]), 21)
        symbols = {}
        last = 0
        for rel in rec["relocations"]:
            p = rel["offset"]
            self.assertGreaterEqual(p, last)
            last = p + 4
            dest = rel["target_va"]
            self.assertEqual(symbols.setdefault(rel["symbol"], dest), dest)
            self.assertEqual(rel["kind"], 9 if rel["target_va"] != rel["resolved_va"] else 4)
            self.assertEqual((rel["width"], rel["addend"]), (4, -4))
            self.assertEqual(obj[p:p+4], bytes(4))
            struct.pack_into("<i", obj, p, dest - (row["start"] + p + 4))
        self.assertEqual(len(symbols), 10)
        self.assertEqual(bytes(obj), placed)

    def test_recorded_controls(self):
        log = (PACKET / "offline.log").read_text()
        self.assertEqual(log.count("matches the saved record"), 2)
        self.assertIn("NEGATIVE normal_option 449 bytes", log)
        self.assertIn("NEGATIVE short_table 454 bytes", log)
        self.assertIn("370 code mutations", log)
        self.assertEqual(log.count("Unwind equal including LSDA"), 2)
        self.assertEqual(log.count("fixed match True"), 8)
        self.assertEqual(log.count("fixed match False"), 6)

    @unittest.skipUnless(TARGET.is_file(), "node #115 absent")
    def test_replay(self):
        proc = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py")], cwd=ROOT,
                              capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        out = proc.stdout
        self.assertIn("454/454 placed", out)
        self.assertIn("21 changed displacements rejected", out)


if __name__ == "__main__":
    unittest.main()
