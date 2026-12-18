"""Node #115 fee bucket comparison and negative controls, static only."""
import json
from pathlib import Path
import runpy
import struct
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-004-i3913-b-bucket"
V = runpy.run_path(str(PACKET / "verify.py"))


class BucketTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows = json.loads((PACKET / "records.json").read_text())["records"]
        cls.source = [bytes.fromhex(x) for x in (PACKET / "source.hex").read_text().splitlines()]
        cls.read = staticmethod(V["ELF"]["image_reader"]((ROOT / "artifacts/node/115/hl-node").read_bytes()))

    def check_change(self, index, modify, message, read=None):
        row = self.rows[index]
        va = row["start"]
        target = bytearray(self.read(va, row["end"] - va))
        source = bytearray(self.source[index])
        modify(source, target, row["relocations"])
        with self.assertRaisesRegex(ValueError, message):
            V["validate"](va, source, target, row["relocations"], read or self.read)

    def test_replay_and_single_registration(self):
        subprocess.run([sys.executable, "-B", PACKET / "verify.py"], cwd=ROOT, check=True)
        shard = "research/byte-windows/fees-b-bucket.json"
        self.assertIn(shard, json.loads((ROOT / "research/byte-windows.json").read_text())["shards"])
        w, = json.loads((ROOT / shard).read_text())["windows"]
        self.assertEqual((w["start"], w["end"]), (0x549A720, 0x549AC06))
        self.assertEqual(w["source"]["body_sha256"], self.rows[0]["source_body_sha256"])
        self.assertEqual([r["comparison"]["raw_equal_bytes"] for r in self.rows], [1194, 611])

    def test_wrong_helper_copy(self):
        def swap(source, target, rows):
            off = rows[2]["offset"]
            struct.pack_into("<i", target, off, 0x57D00B0 - (0x549A720 + off + 4))
        self.check_change(0, swap, "wrong helper copy")

    def test_wrong_key_and_same_address_changed_content(self):
        def redirect(source, target, rows):
            off = rows[2]["offset"]
            struct.pack_into("<i", target, off, 0x929BF9 - (0x549B060 + off + 4))
        self.check_change(1, redirect, "wrong key")
        self.check_change(1, lambda *_: None, "wrong key", lambda *_: b"X")

    def test_unmasked_inline_key(self):
        def change_key(source, target, rows):
            target[0x549A7F7 - 0x549A720] ^= 1
        self.check_change(0, change_key, "non-relocation difference")

    def test_no_placed_source(self):
        def fill(source, target, rows):
            off = rows[0]["offset"]
            source[off] = 1
        self.check_change(0, fill, "untouched rel32")

    def test_wrong_digest(self):
        with self.assertRaisesRegex(ValueError, "not node #115"):
            V["report"](b"", [])
