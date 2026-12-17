"""A cyclic prior_candidate chain must fail fast, never hang the scan."""
import hashlib
import importlib.util
from pathlib import Path
import tempfile
import unittest

TOOL = Path(__file__).resolve().parents[1] / 'tools/census_evidence.py'
_spec = importlib.util.spec_from_file_location('census_evidence', TOOL)
census_evidence = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(census_evidence)


def window(prior):
    return {'id': 'p-x', 'start': 0, 'end': 10,
            'target_body_sha256': 'tgt', 'evidence': 'ev1',
            'source': {'body_sha256': 'b1'}, 'prior_candidate': prior}


class CensusEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def test_cyclic_prior_candidate_raises_instead_of_looping(self):
        prior = {'id': 'p-x', 'start': 0, 'end': 10,
                 'target_body_sha256': 'tgt', 'evidence': 'ev1',
                 'source': {'body_sha256': 'b1'}, 'path': 'ev0'}
        prior['prior_candidate'] = prior
        registry = {'windows': [window(prior)], 'evidence_sha256': {}}
        with self.assertRaisesRegex(ValueError, 'cyclic prior_candidate'):
            census_evidence.own_placements(self.root, registry, 'p-')

    def test_normal_prior_candidate_still_recognized(self):
        digests = {}
        for name in ('ev0', 'ev1'):
            data = name.encode()
            (self.root / name).write_bytes(data)
            digests[name] = hashlib.sha256(data).hexdigest()
        prior = {'id': 'p-x', 'start': 0, 'end': 10,
                 'target_body_sha256': 'tgt', 'path': 'ev0'}
        registry = {'windows': [window(prior)],
                    'evidence_sha256': digests}
        result = census_evidence.own_placements(self.root, registry, 'p-')
        self.assertEqual(result, {
            (self.root / 'ev1', 'p-x', 0, 10, 'b1'),
            (self.root / 'ev0', 'p-x', 0, 10, 'tgt'),
        })


if __name__ == '__main__':
    unittest.main()
