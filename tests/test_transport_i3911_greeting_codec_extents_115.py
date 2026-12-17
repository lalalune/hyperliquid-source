"""RE-012 #3911: Offline verification and corruption controls for node #115
transport greeting codec & maybe_block_in_place extent findings.
"""
from __future__ import annotations

import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
VERIFY_PATH = (
    ROOT / "research/work-items/RE-012-i3911-greeting-codec-extents/verify.py"
)


def load_verify():
    spec = importlib.util.spec_from_file_location("re012_greeting_codec_extents", VERIFY_PATH)
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


class TransportGreetingCodecExtents115Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = load_verify()
        cls.elf = (ROOT / "artifacts/node/115/hl-node").read_bytes()

    def test_pinned_node115_spans_locations_and_fdes(self):
        report = self.mod.verify(ROOT, elf_override=self.elf)
        self.assertEqual(report["target_sha256"], self.mod.TARGET_SHA256)
        self.assertEqual(len(report["spans"]), len(self.mod.EXACT_SPANS))
        self.assertEqual(len(report["locations"]), len(self.mod.LOCATION_RECORDS))
        self.assertEqual(report["locations"]["0x649db00"]["line"], 531)
        self.assertEqual(report["locations"]["0x649db00"]["col"], 9)
        self.assertEqual(report["locations"]["0x64375a8"]["line"], 531)
        self.assertEqual(report["locations"]["0x64375a8"]["col"], 9)

    def test_corrupted_target_digest_rejected(self):
        mutated = bytearray(self.elf)
        mutated[0] ^= 0x01
        with self.assertRaisesRegex(ValueError, "Target SHA-256 mismatch"):
            self.mod.verify(ROOT, elf_override=bytes(mutated))

    def test_corrupted_instruction_span_rejected_when_digest_bypassed(self):
        segs = self.mod.load_pt_load(self.elf)
        # Flip one byte in the 0x5861a87 Box<SystemTime> 16-byte drop arm
        va = 0x5861A87
        mutated = bytearray(self.elf)
        for start, end, off in segs:
            if start <= va < end:
                mutated[off + (va - start)] ^= 0x01
                break
        orig_sha = self.mod.TARGET_SHA256
        try:
            self.mod.TARGET_SHA256 = __import__("hashlib").sha256(mutated).hexdigest()
            with self.assertRaisesRegex(ValueError, "reject_encode_box16_drop_arm"):
                self.mod.verify(ROOT, elf_override=bytes(mutated))
        finally:
            self.mod.TARGET_SHA256 = orig_sha


if __name__ == "__main__":
    unittest.main()
