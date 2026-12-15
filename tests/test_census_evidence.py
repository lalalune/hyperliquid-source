"""Tests for tools/census_evidence.py."""
import hashlib
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))

from census_evidence import is_target_disassembly, own_placements  # noqa: E402


def registry(evidence, evidence_digest):
    return {
        'windows': [{
            'id': 'pre-1', 'start': 1, 'end': 2,
            'target_body_sha256': 't' * 64,
            'evidence': evidence,
            'source': {'body_sha256': 'a' * 64},
            'prior_candidate': {'path': None},
        }],
        'evidence_sha256': {evidence: evidence_digest},
    }


class TestCensusEvidence(unittest.TestCase):
    def test_non_object_record_is_not_disassembly(self):
        row = {'start': 1, 'end': 2, 'fileOffset': 0, 'bytes': '',
               'sha256': '0' * 64, 'instructions': [],
               'ripReferences': [], 'gnuBytePartitionEqual': True}
        self.assertTrue(is_target_disassembly(row))
        self.assertFalse(is_target_disassembly(dict(row, source='compiled.o')))
        for record in (None, [], 'start', 1, True):
            self.assertFalse(is_target_disassembly(record))

    def test_valid_placement_recognized_and_missing_evidence_unverified(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / 'ev.bin').write_bytes(b'evidence')
            digest = hashlib.sha256(b'evidence').hexdigest()
            self.assertEqual(
                own_placements(root, registry('ev.bin', digest), 'pre-'),
                {(root / 'ev.bin', 'pre-1', 1, 2, 'a' * 64)})
            self.assertEqual(
                own_placements(root, registry('missing.bin', digest), 'pre-'),
                set())
            (root / 'dir').mkdir()
            self.assertEqual(
                own_placements(root, registry('dir', digest), 'pre-'),
                set())

    def test_evidence_path_escaping_root_refused(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td) / 'root'
            root.mkdir()
            outside = Path(td) / 'outside.bin'
            outside.write_bytes(b'outside')
            digest = hashlib.sha256(b'outside').hexdigest()
            for evidence in (str(outside), '../outside.bin'):
                with self.assertRaisesRegex(ValueError, 'escapes root'):
                    own_placements(root, registry(evidence, digest), 'pre-')

    def test_malformed_window_and_prior_refused(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bad_prior = registry('ev.bin', '0' * 64)
            bad_prior['windows'][0]['prior_candidate'] = 'x'
            with self.assertRaisesRegex(ValueError, 'prior_candidate'):
                own_placements(root, bad_prior, 'pre-')
            bad_id = registry('ev.bin', '0' * 64)
            bad_id['windows'][0]['id'] = 1
            with self.assertRaisesRegex(ValueError, 'window id'):
                own_placements(root, bad_id, 'pre-')


if __name__ == '__main__':
    unittest.main()
