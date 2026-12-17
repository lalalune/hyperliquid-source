"""Complete-FDE controls for the upper #115 deque search packet."""
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-i3906-b-ring-search"
SPEC = importlib.util.spec_from_file_location("foundation_b_ring_search", PACKET / "verify.py")
proof = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(proof)


class RingSearch(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = proof.TARGET.read_bytes()
        cls.saved = bytes.fromhex((PACKET / "rebuilt.hex").read_text())
        cls.records = json.loads((PACKET / "records.json").read_text())
        starts = {int(r["start"], 16) for r in cls.records["records"]}
        cls.fdes = {f["start"]: f for f in proof.eh_frame_records(cls.data)[1]
                    if f["start"] in starts}

    def test_digest_extents_and_registry(self):
        self.assertEqual(proof.digest(self.data), proof.SHA)
        result = proof.compare(self.data, self.fdes, self.saved)
        self.assertEqual(result, self.records)
        self.assertFalse(result["identity"])
        self.assertEqual(sum(r["size"] for r in result["records"]), 2042)
        index = json.loads((ROOT / "research/byte-windows.json").read_text())
        self.assertIn(str(proof.SHARD.relative_to(ROOT)), index["shards"])
        windows = json.loads(proof.SHARD.read_text())["windows"]
        self.assertEqual(len(windows), 4)
        for w, row in zip(windows, result["records"], strict=True):
            self.assertEqual(w["component"], "foundation")
            self.assertEqual(w["dependency"], "rust-alloc")
            self.assertEqual(w["target"], "node115")
            self.assertEqual(w["id"], f'node115-foundation-b-ring-search-{w["start"]:x}')
            self.assertEqual(hex(w["start"]), row["start"])
            self.assertEqual(hex(w["end"]), row["end"])
            self.assertEqual(w["target_body_sha256"], row["target_sha256"])
            self.assertEqual(w["source"]["body_sha256"], row["compiled_sha256"])
            self.assertEqual(w["source"]["offset"], row["offset"])
            self.assertEqual(w["source"]["length"], row["size"])
            self.assertIsNone(w["relocations"])
            for p in (w["evidence"], w["source"]["path"]):
                self.assertEqual(index["evidence_sha256"][p], proof.digest((ROOT / p).read_bytes()))

    def test_wrong_extent_and_corrupt_symbol(self):
        for row in self.records["records"]:
            start = int(row["start"], 16)
            with self.subTest(address=row["start"]):
                fdes = self.fdes.copy()
                fdes[start] = dict(fdes[start], end=fdes[start]["end"] - 1)
                with self.assertRaisesRegex(ValueError, "extent"):
                    proof.compare(self.data, fdes, self.saved)
                damaged = bytearray(self.saved)
                damaged[row["offset"] + row["size"] - 1] ^= 1
                with self.assertRaisesRegex(ValueError, "raw mismatch"):
                    proof.compare(self.data, self.fdes, damaged)

    def test_external_reference_controls(self):
        for code in ("e800000000", "488b0500000000", "eb40", "ffe0"):
            with self.subTest(code=code), self.assertRaises(ValueError):
                proof.check_leaf(bytes.fromhex(code))


if __name__ == "__main__":
    unittest.main()
