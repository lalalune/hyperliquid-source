"""RE-012 #3927. Check pair comparisons and the limits on masked fields."""
import importlib.util
from pathlib import Path
import subprocess
import sys
import unittest

PACKET = Path('research/work-items/RE-012-i3927-cancellation-pairs')
spec = importlib.util.spec_from_file_location('cancel_pairs', PACKET / 'verify.py')
pairs = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pairs)


class CancellationPairs(unittest.TestCase):
    def test_node115_replay(self):
        log = subprocess.check_output([sys.executable, '-B', PACKET / 'verify.py'])
        self.assertEqual(log, (PACKET / 'offline.log').read_bytes())

    def test_displacement_bounds(self):
        left = bytes.fromhex('e8 44 33 22 11 c3')
        right = bytes.fromhex('e8 33 22 11 00 c3')
        field = [(1, 'call', 0)]
        pairs.compare(left, right, field, field)
        for other in ([(2, 'call', 0)], [(1, 'jmp', 0)], []):
            with self.assertRaises(ValueError):
                pairs.compare(left, right, field, other)
        for bad in (b'\xe9' + right[1:], right[:-1] + b'\x90'):
            with self.assertRaisesRegex(ValueError, 'fixed bytes'):
                pairs.compare(left, bad, field, field)
