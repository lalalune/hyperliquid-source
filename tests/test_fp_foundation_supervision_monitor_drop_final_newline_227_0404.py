"""Final newline regression (seri227): research/byte-windows/fp-foundation-supervision-monitor-drop.json must end with a newline,
like the other registry shard files (the shard writer appends one).
"""
import json, unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/byte-windows/fp-foundation-supervision-monitor-drop.json'
class RegressionTests(unittest.TestCase):
    def test_ends_with_single_newline_and_parses(self):
        raw = TARGET.read_bytes()
        self.assertTrue(raw.endswith(b'\n'))
        self.assertFalse(raw.endswith(b'\n\n'))
        json.loads(raw)
if __name__ == '__main__':
    unittest.main()
