#!/usr/bin/env python3
"""Exercise the committed node #115 .eh_frame CIE census checker.

The checker at tools/foundation_ehframe_cie_census.py reads
artifacts/node/115/hl-node in place and compares its own derived CIE and FDE
census with research/work-items/RE-001-node115-ehframe-cie-census/evidence.json.
This test imports that actual checker and runs it; it does not reimplement the
parse and it never executes or copies the target.
"""
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CHECKER = ROOT / 'tools' / 'foundation_ehframe_cie_census.py'
EVIDENCE = (ROOT / 'research' / 'work-items'
            / 'RE-001-node115-ehframe-cie-census' / 'evidence.json')


def load_checker():
    spec = importlib.util.spec_from_file_location(
        'foundation_ehframe_cie_census_checker', CHECKER)
    if spec is None or spec.loader is None:
        raise AssertionError('cannot load checker %s' % CHECKER)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class CensusCheckerTest(unittest.TestCase):
    def setUp(self):
        self.module = load_checker()
        self.assertEqual(self.module.EVIDENCE, EVIDENCE)

    def test_saved_packet_matches_the_pinned_target(self):
        recorded = json.loads(EVIDENCE.read_text(encoding='utf-8'))
        self.assertEqual(recorded['target_sha256'], self.module.TARGET_SHA256)
        self.assertEqual(recorded['target_size'], self.module.TARGET_SIZE)
        self.assertEqual(self.module.main([]), 0)

    def test_tampered_recorded_extent_is_rejected(self):
        recorded = json.loads(EVIDENCE.read_text(encoding='utf-8'))
        recorded['fde_census']['extent_bytes_total'] += 1
        with tempfile.TemporaryDirectory() as directory:
            tampered = Path(directory) / 'evidence.json'
            tampered.write_text(json.dumps(recorded), encoding='utf-8')
            self.module.EVIDENCE = tampered
            try:
                with self.assertRaises(self.module.CheckError):
                    self.module.main([])
            finally:
                self.module.EVIDENCE = EVIDENCE

    def test_authentication_rejects_a_different_target_identity(self):
        with self.assertRaises(self.module.CheckError):
            self.module.authenticate(self.module.TARGET_SIZE, '0' * 64)
        with self.assertRaises(self.module.CheckError):
            self.module.authenticate(self.module.TARGET_SIZE + 1,
                                     self.module.TARGET_SHA256)


class EncodedFormatTest(unittest.TestCase):
    """DW_EH_PE format nibble: 0x00 is absptr, 0x01 is ULEB128."""

    def setUp(self):
        self.module = load_checker()

    def test_uleb128_format_is_variable_length(self):
        # 0x1234 as ULEB128, followed by the next field's bytes.
        buf = bytes([0xb4, 0x24]) + b'\xaa' * 8
        self.assertEqual(self.module.read_encoded(buf, 0, 0x01, 0),
                         (0x1234, 2))
        self.assertEqual(self.module.read_encoded(buf, 0, 0x11, 0x1000),
                         (0x2234, 2))

    def test_absptr_format_is_native_width(self):
        import struct
        buf = struct.pack('<Q', 0xdeadbeef)
        self.assertEqual(self.module.read_encoded(buf, 0, 0x00, 0),
                         (0xdeadbeef, 8))

    def test_pinned_pcrel_sdata4_unchanged(self):
        import struct
        buf = struct.pack('<i', 0x100)
        self.assertEqual(self.module.read_encoded(buf, 0, 0x1b, 0x1000),
                         (0x1100, 4))

    def test_oversized_uleb128_rejected(self):
        # 10-byte ULEB128 whose final byte sets bit 64: above MASK64.
        with self.assertRaises(self.module.CheckError):
            self.module.read_encoded(b'\xff' * 9 + b'\x02', 0, 0x01, 0)
        # The largest valid 64-bit ULEB128 still decodes exactly.
        self.assertEqual(
            self.module.read_encoded(b'\xff' * 9 + b'\x01', 0, 0x01, 0),
            ((1 << 64) - 1, 10))

    def test_truncated_fixed_width_raises_check_error(self):
        for buf, enc in ((b'\x00' * 4, 0x00), (b'\x00' * 2, 0x0b)):
            with self.assertRaises(self.module.CheckError):
                self.module.read_encoded(buf, 0, enc, 0)

    def test_unknown_format_still_rejected(self):
        with self.assertRaises(self.module.CheckError):
            self.module.read_encoded(b'\x00' * 8, 0, 0x05, 0)


if __name__ == '__main__':
    unittest.main()
