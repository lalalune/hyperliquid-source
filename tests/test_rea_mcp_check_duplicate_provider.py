"""Duplicate provider candidates must not decide the Ghidra gate (#115).

Candidates are keyed by provider id, but validate_binary_session kept
the last ghidra entry: an 'available' second entry masked an
'unavailable' first one in the --require-ghidra verdict (and the
reverse ordering reported unavailable for an available provider).
"""
import copy
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
from rea_mcp_check import validate_binary_session

VERSION = '7.2.0'
STATE = {'result': {
    'server_identity': {'package': {'version': VERSION}, 'catalog': []},
    'open': False,
    'analysis_provider_candidates': [
        {'provider': {'id': 'native'}, 'availability': {'status': 'available'}},
        {'provider': {'id': 'ghidra'}, 'availability': {'status': 'available'}}]}}


def with_candidates(candidates):
    state = copy.deepcopy(STATE)
    state['result']['analysis_provider_candidates'] = candidates
    return state


def candidate(provider, status):
    return {'provider': {'id': provider}, 'availability': {'status': status}}


class DuplicateProviderTests(unittest.TestCase):
    def test_unique_candidates_unchanged(self):
        identity, ghidra = validate_binary_session(
            copy.deepcopy(STATE), VERSION)
        self.assertEqual(ghidra['availability']['status'], 'available')

    def test_duplicate_ghidra_refused_either_order(self):
        for statuses in (('unavailable', 'available'),
                         ('available', 'unavailable')):
            state = with_candidates(
                [candidate('ghidra', status) for status in statuses])
            with self.subTest(statuses=statuses):
                with self.assertRaisesRegex(RuntimeError, 'duplicate'):
                    validate_binary_session(state, VERSION)

    def test_duplicate_other_provider_refused(self):
        state = with_candidates([
            candidate('native', 'available'),
            candidate('native', 'unavailable'),
            candidate('ghidra', 'available')])
        with self.assertRaisesRegex(RuntimeError, 'duplicate'):
            validate_binary_session(state, VERSION)


if __name__ == '__main__':
    unittest.main()
