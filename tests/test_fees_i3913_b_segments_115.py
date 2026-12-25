"""Compact volume fold controls for #115, including the extended twin."""
import json
from pathlib import Path
import runpy
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-004-i3913-b-segments"
V = runpy.run_path(str(PACKET / "verify.py"))

sys.path.insert(0, str(Path(__file__).resolve().parent))
from replaced_rows import unfilled  # noqa: E402


class SegmentedVolumeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.obj = bytes.fromhex((PACKET / "source.hex").read_text())
        cls.record = json.loads((PACKET / "records.json").read_text())["records"][0]
        cls.rows = cls.record["relocations"]
        image = (ROOT / "artifacts/node/115/hl-node").read_bytes()
        text, = [s for s in V["sections"](image) if s["name"] == ".text"]
        delta = text["address"] - text["offset"]
        cls.compact, cls.twin = [image[a-delta:a-delta+363] for a in (V["START"], V["EXTENDED"])]

    def test_static_replay(self):
        subprocess.run([sys.executable, "-B", PACKET / "verify.py"], cwd=ROOT, check=True)
        shard = "research/byte-windows/fees-b-segments.json"
        self.assertIn(shard, json.loads((ROOT / "research/byte-windows.json").read_text())["shards"])
        row, = map(unfilled, json.loads((ROOT / shard).read_text())["windows"])
        self.assertEqual((row["start"], row["end"]), (0x5AB7F60, 0x5AB80CB))
        self.assertEqual(row["source"]["body_sha256"], V["sha"](self.obj))

    def test_masked_twin_is_rejected(self):
        self.assertTrue(V["compare"](self.obj, self.twin, self.rows)["relocation_qualified"])
        with self.assertRaisesRegex(ValueError, "wrong helper copy"):
            V["validate"](self.obj, self.twin, self.rows, V["EXTENDED"])

    def test_wrong_layout_symbol(self):
        rows = [dict(r) for r in self.rows]
        rows[0]["symbol"] = rows[0]["symbol"].replace("compact", "extended")
        with self.assertRaisesRegex(ValueError, "compiled helper"):
            V["validate"](self.obj, self.compact, rows)

    def test_bad_leading_tag_or_extent(self):
        corrupt = bytearray(self.compact)
        corrupt[28] ^= 1
        with self.assertRaisesRegex(ValueError, "non-relocation difference"):
            V["validate"](self.obj, corrupt, self.rows)
        with self.assertRaisesRegex(ValueError, "extent"):
            V["validate"](self.obj[:-1], self.compact, self.rows)
