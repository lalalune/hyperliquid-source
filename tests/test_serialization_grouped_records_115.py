"""Static RE-005 object, FDE, call and corruption checks."""
from pathlib import Path
import subprocess
import sys
import unittest


class GroupedRecordTests(unittest.TestCase):
    def test_rebuild_with_controls(self):
        root = Path(__file__).resolve().parents[1]
        script = root / 'research/work-items/RE-005-node115-serialization-grouped-records/rebuild.py'
        result = subprocess.run([sys.executable, '-B', script, '--controls'], cwd=root,
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        for address, count in [('0x2e41660', 532), ('0x2e41ae0', 493), ('0x5968d20', 466)]:
            self.assertIn(f"non-reloc equal {count} unique ['{address}']", result.stdout)
        self.assertIn('two builds identical, 9 target mutations rejected', result.stdout)
