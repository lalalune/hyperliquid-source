from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import decimal_scaled_u64 as scaled


class IntSubclass(int):
    pass


class ModrmLengthExactness(unittest.TestCase):
    def test_normal_lengths_unchanged(self):
        self.assertEqual(scaled.modrm_length(b'\xc0', 0), 1)          # mod=3
        self.assertEqual(scaled.modrm_length(bytes([0x04, 0x25]), 0), 6)  # SIB + disp32
        self.assertEqual(scaled.modrm_length(b'\x00\x45', 1), 2)      # mod=1, disp8

    def test_non_exact_data_refused(self):
        for data in ([0xc0], bytearray(b'\xc0'), memoryview(b'\xc0')):
            with self.assertRaises(scaled.ToolError):
                scaled.modrm_length(data, 0)

    def test_non_exact_or_out_of_range_offset_refused(self):
        for p in (True, IntSubclass(1), -1, 2, 1.0):
            with self.assertRaises(scaled.ToolError):
                scaled.modrm_length(b'\x00\xc0', p)

    def test_truncated_sib_refused_as_tool_error(self):
        with self.assertRaises(scaled.ToolError):
            scaled.modrm_length(b'\x04', 0)


if __name__ == '__main__':
    unittest.main()
