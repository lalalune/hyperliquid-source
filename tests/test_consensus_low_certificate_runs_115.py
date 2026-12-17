"""Static controls for RE-008 certificate voter compaction."""
import runpy
import unittest
from pathlib import Path

PACKET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-008-node115-consensus-low-certificate-runs'


class CertificateRuns(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.api = runpy.run_path(str(PACKET / 'verify.py'))

    def test_retained_fdes_and_callers(self):
        self.api['verify'](False)

    def test_no_masks_or_truncation(self):
        compare = self.api['compare']
        for bad in (b'ab', b'abcd', b'abd'):
            with self.assertRaises(ValueError):
                compare(b'abc', bad)

    def test_relocation_inside_leaf_rejected(self):
        guard = self.api['no_relocations']
        guard([99, 120], 100, 120)
        for offset in [100, 119]:
            with self.assertRaises(ValueError):
                guard([offset], 100, 120)
