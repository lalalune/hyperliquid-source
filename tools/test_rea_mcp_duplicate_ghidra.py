#!/usr/bin/env python3
"""Two ghidra provider candidates must fail closed, not last-one-wins."""
import os
import sys
import unittest

sys.path.append(os.path.dirname(os.path.abspath(__file__)))
import rea_mcp_check as mod  # noqa: E402


def state(candidates):
    return {'result': {
        'server_identity': {'package': {'version': '7.2.0'}, 'catalog': {}},
        'open': False,
        'analysis_provider_candidates': candidates,
    }}


def candidate(status):
    return {'provider': {'id': 'ghidra'}, 'availability': {'status': status}}


class DuplicateGhidra(unittest.TestCase):
    def test_single_ghidra_candidate_accepted(self):
        _identity, ghidra = mod.validate_binary_session(
            state([candidate('available')]), '7.2.0')
        self.assertEqual(ghidra['availability']['status'], 'available')

    def test_duplicate_ghidra_candidates_refused(self):
        with self.assertRaises(RuntimeError):
            mod.validate_binary_session(
                state([candidate('unavailable'), candidate('available')]),
                '7.2.0')


if __name__ == '__main__':
    unittest.main()
