"""Reservation work refs must name a real issue/PR number.

The ownership-snapshot validator already rejects snapshot keys that are
zero or carry a leading zero; a grant handoff/prior-work URL naming
pull/0 or issues/0000 points at no GitHub object and must be refused
the same way instead of validating as a preserved handoff link.
"""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import question_registry as qr


def ledger(handoff_url, prior_work=()):
    return {
        'schema_version': 1,
        'coordinator': 'coord',
        'updated_at': '2026-12-27T00:00:00Z',
        'grants': [{
            'question_id': 'qcp-a',
            'definition_revision': 'r1',
            'owner': 'alice',
            'reservation_revision': 1,
            'granted_at': '2026-12-27T00:00:00Z',
            'expires_at': '2026-12-28T00:00:00Z',
            'handoff_url': handoff_url,
            'supersedes': None,
            'prior_work': list(prior_work),
        }],
    }


BASE = 'https://github.com/lalalune/hyperliquid-source'


class WorkRefNumber(unittest.TestCase):
    def test_zero_and_leading_zero_refs_refused(self):
        for url in (f'{BASE}/pull/0', f'{BASE}/issues/0000',
                    f'{BASE}/pull/01'):
            with self.subTest(url=url):
                with self.assertRaises(ValueError):
                    qr.validate_reservations(ledger(url), {'qcp-a'})
        with self.assertRaises(ValueError):
            qr.validate_reservations(
                ledger(f'{BASE}/pull/1', [f'{BASE}/issues/0']), {'qcp-a'})

    def test_real_refs_still_validate(self):
        data = ledger(f'{BASE}/pull/46408#issuecomment-1',
                      [f'{BASE}/issues/115'])
        self.assertIs(qr.validate_reservations(data, {'qcp-a'}), data)


if __name__ == '__main__':
    unittest.main()
