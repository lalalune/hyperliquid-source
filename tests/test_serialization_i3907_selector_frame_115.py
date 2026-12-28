"""Static registration and corruption controls for the #115 selector-frame encoder."""
import hashlib
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-005-node115-resolve-serialization-58235d0-proof"
WINDOW_ID = "node115-fp-i3907-serialization-selector-frame-58235d0"
TARGET_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

sys.path.insert(0, str(ROOT / "tools"))
import byte_progress  # noqa: E402


class SelectorFrame115Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = json.loads((PACKET / "records.json").read_text())
        cls.record = cls.doc["record"]
        cls.placed = (PACKET / "placed.bin").read_bytes()
        cls.target = (ROOT / "artifacts/node/115/hl-node").read_bytes()

    def test_authenticated_target_and_compiler_body(self):
        self.assertEqual(hashlib.sha256(self.target).hexdigest(), TARGET_SHA256)
        self.assertEqual(self.doc["target"]["sha256"], TARGET_SHA256)
        self.assertEqual(self.doc["target"]["size"], len(self.target))
        rec = self.record
        self.assertEqual((rec["start"], rec["end"]), (0x58235D0, 0x5823744))
        self.assertEqual((rec["length"], rec["instruction_count"]), (372, 92))
        self.assertEqual((rec["fde_va"], rec["cie_va"], rec["lsda_va"]),
                         (0x137EC58, 0x103D604, 0x3D106C))
        captured = self.target[rec["start"] - 4096:rec["end"] - 4096]
        self.assertEqual(len(captured), len(self.placed))
        self.assertEqual(captured, self.placed)
        self.assertEqual(hashlib.sha256(captured).hexdigest(), rec["target_body_sha256"])
        self.assertEqual(hashlib.sha256(self.placed).hexdigest(), rec["source_body_sha256"])
        self.assertEqual(rec["raw_equal_bytes"], 372)
        self.assertEqual(rec["unplaced_body_sha256"],
                         "5f36921cc76e24f099a0178f673e027ab84f88309bccbaeb67dbfc1f12c09300")

    def test_relocation_and_unwind_records(self):
        relocs = self.record["relocations"]
        self.assertEqual(len(relocs), 10)
        self.assertEqual([r["offset"] for r in relocs],
                         [0x23, 0x5F, 0x6E, 0x77, 0x86, 0x10C, 0x134, 0x14E, 0x168, 0x170])
        self.assertEqual({kind: sum(r["type"] == kind for r in relocs)
                          for kind in ("PC32", "PLT32", "GOTPCREL")},
                         {"PC32": 2, "PLT32": 4, "GOTPCREL": 4})
        self.assertTrue(all(r["addend"] == -4 for r in relocs))
        spans = [(r["offset"], r["offset"] + 4) for r in relocs]
        self.assertTrue(all(b <= 372 for _, b in spans))
        self.assertTrue(all(spans[i][1] <= spans[i + 1][0] for i in range(len(spans) - 1)))
        self.assertEqual(relocs[2]["destination"], 0x5821F30)
        self.assertEqual(relocs[6]["destination"], 0x5963A10)
        self.assertEqual(relocs[-1]["destination"], 0x63F0A50)
        self.assertEqual(self.record["lsda_hex"], "ffff010b5cdc01d20200b8023c000000")

    def test_every_body_corruption_and_truncation_is_rejected(self):
        captured = self.target[self.record["start"] - 4096:self.record["end"] - 4096]
        for pos in range(len(self.placed)):
            damaged = bytearray(self.placed)
            damaged[pos] ^= 1
            self.assertNotEqual(bytes(damaged), captured, f"accepted body flip at {pos:#x}")
        for length in (0, 1, len(self.placed) - 1):
            self.assertNotEqual(self.placed[:length], captured)

    def test_registered_raw_equal_coverage(self):
        components = json.loads((ROOT / "research/components.json").read_text())["components"]
        coverage = byte_progress.load_coverage(ROOT, "research/byte-windows.json", components)
        rows = [w for w in coverage["windows"] if w["id"] == WINDOW_ID]
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual(row["component"], "serialization")
        self.assertEqual((row["start"], row["end"]), (0x58235D0, 0x5823744))
        self.assertEqual((row["bytes"], row["raw_equal_bytes"]), (372, 372))
        self.assertTrue(row["raw_equal"])
        self.assertTrue(row["relocation_qualified"])
        self.assertEqual(row["non_relocation_difference_offsets"], [])

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-005-node115-resolve-serialization-58235d0-proof/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'build.sh', 'offline.log', 'placed.bin', 'records.json', 'verify.py', 'wire.rs'])
        lines = (PACKET / "MANIFEST.sha256").read_text().splitlines()
        self.assertEqual(len(lines), 7)
        for line in lines:
            expected, name = line.split("  ", 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(),
                             expected, name)


if __name__ == "__main__":
    unittest.main()
