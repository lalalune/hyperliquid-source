"""Static controls for the wide deque searches in #115 upper .text."""
import importlib.util
import json
from pathlib import Path
import struct
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-i3906-b-wide-search"
SPEC = importlib.util.spec_from_file_location("foundation_b_wide", PACKET / "verify.py")
proof = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(proof)


class WideSearch(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = proof.ring.TARGET.read_bytes()
        cls.compiled = bytes.fromhex((PACKET / "rebuilt.hex").read_text())
        cls.records = json.loads((PACKET / "records.json").read_text())
        pcs = {int(row["start"], 16) for row in cls.records["records"]}
        pcs.update(caller for caller, _, _ in proof.CALLERS)
        cls.fdes = {f["start"]: f for f in proof.ring.eh_frame_records(cls.image)[1]
                    if f["start"] in pcs}

    def test_exact_fdes_and_dependency_shard(self):
        self.assertEqual(proof.ring.digest(self.image), proof.ring.SHA)
        result = proof.compare(self.image, self.fdes, self.compiled)
        self.assertEqual(result, self.records)
        self.assertFalse(result["identity"])
        self.assertEqual(sum(r["size"] for r in result["records"]), 1164)
        self.assertEqual(len(result["incoming_calls"]), 2)
        shard = "research/byte-windows/foundation-b-wide-search.json"
        registry = json.loads((ROOT / "research/byte-windows.json").read_text())
        self.assertIn(shard, registry["shards"])
        windows = json.loads((ROOT / shard).read_text())["windows"]
        self.assertEqual(len(windows), 2)
        for w, row in zip(windows, result["records"], strict=True):
            self.assertEqual(w["component"], "foundation")
            self.assertEqual(w["dependency"], "rust-alloc")
            self.assertEqual(w["target"], "node115")
            self.assertEqual(w["id"], f'node115-foundation-b-wide-search-{w["start"]:x}')
            self.assertEqual(hex(w["start"]), row["start"])
            self.assertEqual(hex(w["end"]), row["end"])
            self.assertEqual(w["target_body_sha256"], row["target_sha256"])
            self.assertEqual(w["source"]["body_sha256"], row["compiled_sha256"])
            self.assertEqual(w["source"]["offset"], row["offset"])
            self.assertIsNone(w["relocations"])
            for p in (w["evidence"], w["source"]["path"]):
                self.assertEqual(registry["evidence_sha256"][p], proof.ring.digest((ROOT / p).read_bytes()))

    def test_reject_byte_and_extent_changes(self):
        for row in self.records["records"]:
            start = int(row["start"], 16)
            with self.subTest(start=row["start"]):
                damaged = bytearray(self.compiled)
                damaged[row["offset"]] ^= 1
                with self.assertRaisesRegex(ValueError, "raw mismatch"):
                    proof.compare(self.image, self.fdes, damaged)
                changed = dict(self.fdes)
                changed[start] = dict(changed[start], end=changed[start]["end"] + 1)
                with self.assertRaisesRegex(ValueError, "FDE drift"):
                    proof.compare(self.image, changed, self.compiled)

    def test_redirect_to_identical_body_is_rejected(self):
        text, = (s for s in proof.ring.sections(self.image) if s["name"] == ".text")
        for i, (_, pc, _) in enumerate(proof.CALLERS):
            with self.subTest(pc=hex(pc)):
                other = proof.CALLERS[1-i][2]
                offset = pc - text["address"] + text["offset"]
                damaged = bytearray(self.image)
                struct.pack_into("<i", damaged, offset + 1, other - pc - 5)
                with self.assertRaisesRegex(ValueError, "redirected call"):
                    proof.compare(bytes(damaged), self.fdes, self.compiled)


if __name__ == "__main__":
    unittest.main()
