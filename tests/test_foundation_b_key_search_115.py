"""Static controls for the signed and array-key deque searches in #115 upper .text."""
import importlib.util
import json
from pathlib import Path
import struct
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research/work-items/RE-001-i3906-b-key-search"
SPEC = importlib.util.spec_from_file_location("foundation_b_key", PACKET / "verify.py")
proof = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(proof)


class KeySearch(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.image = proof.ring.TARGET.read_bytes()
        cls.compiled = bytes.fromhex((PACKET / "rebuilt.hex").read_text(encoding='utf-8'))
        cls.records = json.loads((PACKET / "records.json").read_text(encoding='utf-8'))
        pcs = {int(row["start"], 16) for row in cls.records["records"]}
        pcs.update(caller for caller, _, _ in proof.CALLERS)
        cls.fdes = {f["start"]: f for f in proof.ring.eh_frame_records(cls.image)[1]
                    if f["start"] in pcs}

    def test_exact_fdes_and_dependency_shard(self):
        self.assertEqual(proof.ring.digest(self.image), proof.ring.SHA)
        result = proof.compare(self.image, self.fdes, self.compiled)
        self.assertEqual(result, self.records)
        self.assertFalse(result["identity"])
        self.assertEqual(sum(r["size"] for r in result["records"]), 1869)
        self.assertEqual(len(result["incoming_calls"]), 4)
        shard = "research/byte-windows/foundation-b-key-search.json"
        registry = json.loads((ROOT / "research/byte-windows.json").read_text(encoding='utf-8'))
        self.assertIn(shard, registry["shards"])
        windows = json.loads((ROOT / shard).read_text(encoding='utf-8'))["windows"]
        self.assertEqual(len(windows), 3)
        rows = [r for r in result["records"] if r["start"] != "0x57fa110"]
        for w, row in zip(windows, rows, strict=True):
            self.assertEqual(w["component"], "foundation")
            self.assertEqual(w["dependency"], "rust-alloc")
            self.assertEqual(w["target"], "node115")
            self.assertEqual(w["id"], f'node115-foundation-b-key-search-{w["start"]:x}')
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

    def test_no_external_reference_controls(self):
        for code in ("e800000000", "488b0500000000", "eb40", "ffe0"):
            with self.subTest(code=code), self.assertRaises(ValueError):
                proof.ring.check_leaf(bytes.fromhex(code))

    def test_reject_lsda_and_trailing_source_bytes(self):
        for row in self.records["records"]:
            start = int(row["start"], 16)
            changed = dict(self.fdes)
            changed[start] = dict(changed[start], lsda=1)
            with self.assertRaisesRegex(ValueError, "FDE drift"):
                proof.compare(self.image, changed, self.compiled)
        with self.assertRaisesRegex(ValueError, "stream size"):
            proof.compare(self.image, self.fdes, self.compiled + b"\x00")

    def test_redirect_to_different_search_is_rejected(self):
        _, pc, _ = proof.CALLERS[0]
        other = proof.CALLERS[1][2]
        text, = (s for s in proof.ring.sections(self.image) if s["name"] == ".text")
        offset = pc - text["address"] + text["offset"]
        damaged = bytearray(self.image)
        struct.pack_into("<i", damaged, offset + 1, other - pc - 5)
        with self.assertRaisesRegex(ValueError, "redirected call"):
            proof.compare(bytes(damaged), self.fdes, self.compiled)


if __name__ == "__main__":
    unittest.main()
