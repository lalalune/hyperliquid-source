import importlib.util
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-001-destructor-pair-115'
spec = importlib.util.spec_from_file_location('destructor_verify_0834', PACKET / 'verify.py')
packet = importlib.util.module_from_spec(spec)
spec.loader.exec_module(packet)

class FramesExact(unittest.TestCase):
    FRESH = "00358c70 0000001c 00358c74 FDE cie=00000000 pc=0005f10180..0005f101b2\n  DW_CFA_advance_loc: 12 to 0005f1018c\n"

    def test_truncated_and_deleted_rows_rejected(self):
        rows = self.FRESH.splitlines()
        self.assertIsNone(packet.frames_mismatch(rows, self.FRESH, expected=2))
        # A truncated row is a substring of the fresh dump: used to pass.
        truncated = [rows[0][:40], rows[1]]
        self.assertIsNotNone(packet.frames_mismatch(truncated, self.FRESH, expected=2))
        # Deleting a row used to pass: nothing pinned the count.
        self.assertIsNotNone(packet.frames_mismatch(rows[:1], self.FRESH, expected=2))


if __name__ == '__main__':
    unittest.main()
