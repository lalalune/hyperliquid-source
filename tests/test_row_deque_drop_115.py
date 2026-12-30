"""Replay of the row deque destructor and its compilation evidence."""
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-002-node115-row-deque-drop"
SHARD = ROOT / "research/byte-windows/dep-row-deque-drop.json"
TARGET = ROOT / "artifacts/node/115/hl-node"


class RowDequeDrop(unittest.TestCase):
    def test_manifest(self):
        files = {p.name for p in PACKET.iterdir() if p.is_file()} - {"MANIFEST.sha256"}
        rows = [line.split() for line in (PACKET / "MANIFEST.sha256").read_text().splitlines()]
        self.assertEqual(files, {name for _, name in rows})
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-node115-row-deque-drop/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'main.rs', 'offline.log', 'placed.bin', 'records.json', 'tree.bin', 'verify.py'])
        for sha, name in rows:
            self.assertEqual(sha, hashlib.sha256((PACKET / name).read_bytes()).hexdigest())

    def test_placed_and_original(self):
        records = json.loads((PACKET / "records.json").read_bytes())["records"]
        row, = json.loads(SHARD.read_bytes())["windows"]
        placed = (PACKET / "placed.bin").read_bytes()
        self.assertEqual(len(placed), 1138)
        self.assertEqual((row["start"], row["end"]), (0x2501790, 0x2501A87))
        self.assertEqual((row["component"], row["dependency"]), ("foundation", "rust-alloc"))
        self.assertEqual(row["source"]["path"], str((PACKET / "placed.bin").relative_to(ROOT)))
        self.assertEqual((row["source"]["offset"], row["source"]["length"]), (0, 759))
        self.assertEqual(row["source"]["body_sha256"], row["target_body_sha256"])
        self.assertEqual(row["source"]["body_sha256"], records[0]["source_body_sha256"])
        self.assertEqual([r["registration"] for r in records], [True, False])
        self.assertEqual(records[0]["callers"], [0x2BDF059, 0x2C91144])
        self.assertEqual(records[1]["callers"], [0x2C9116B])
        for rec, va, offset, n, fixed, fields in [
            (records[0], 0x2501790, 0, 759, 751, [143, 470]),
            (records[1], 0x24842D0, 759, 379, 367, [28, 59, 91]),
        ]:
            self.assertEqual((rec["start"], rec["end"]), (va, va+n))
            self.assertEqual((rec["source_offset"], rec["source_length"]), (offset, n))
            body = bytearray((PACKET / rec["unlinked_path"]).read_bytes())
            self.assertEqual(hashlib.sha256(body).hexdigest(), rec["unlinked_sha256"])
            self.assertEqual(len(body), n)
            self.assertEqual(rec["unlinked_raw_equal_bytes"], fixed)
            self.assertEqual(rec["non_relocation_bytes"], fixed)
            self.assertEqual(rec["raw_equal_bytes"], n)
            self.assertEqual([r["offset"] for r in rec["relocations"]], fields)
            self.assertIsNone(rec["lsda"])
            self.assertTrue(rec["cie"] and rec["cfa"])
            for rel in rec["relocations"]:
                p = rel["offset"]
                if p in (28, 91):
                    self.assertEqual((rel["kind"], rel["symbol"]), (4, "10dying_next"))
                    self.assertEqual(rel["target_va"], 0x2441210)
                else:
                    self.assertEqual((rel["kind"], rel["symbol"]), (9, "_rjem_sdallocx"))
                    self.assertEqual((rel["target_va"], rel["resolved_va"]), (0x64DF4A0, 0x635DE30))
                self.assertEqual((rel["width"], rel["addend"]), (4, -4))
                self.assertEqual(body[p:p+4], bytes(4))
                struct.pack_into("<i", body, p, rel["target_va"] - (va+p+4))
            self.assertEqual(bytes(body), placed[offset:offset+n])
            self.assertEqual(hashlib.sha256(body).hexdigest(), rec["source_body_sha256"])
            self.assertEqual(rec["source_body_sha256"], rec["target_body_sha256"])

    def test_recorded_controls(self):
        log = (PACKET / "offline.log").read_text()
        self.assertEqual(log.count("matches the saved record"), 2)
        self.assertIn("NEGATIVE wrong_option 807 bytes", log)
        self.assertIn("NEGATIVE wrong_width 759 bytes", log)
        self.assertIn("751 code mutations", log)
        self.assertEqual(log.count("Unwind equal"), 4)

    @unittest.skipUnless(TARGET.is_file(), "node #115 absent")
    def test_replay(self):
        proc = subprocess.run([sys.executable, "-B", str(PACKET / "verify.py")], cwd=ROOT,
                              capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        out = proc.stdout
        self.assertIn("759/759 placed", out)
        self.assertIn("2 changed displacements rejected", out)
        self.assertIn("Both callers verified", out)
        self.assertIn("379/379 placed", out)


if __name__ == "__main__":
    unittest.main()
