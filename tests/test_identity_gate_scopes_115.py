"""The record of the reopened identity gates of transport, fees and bridge: tables, totals and the comparison of recount.py.

recount.py --check needs the recorded commit in the clone, so it is run by hand; offline.log has the output.
"""
import csv
import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-001-node115-identity-gate-scopes'

spec = importlib.util.spec_from_file_location('identity_gate_scopes_recount', PACKET / 'recount.py')
recount = importlib.util.module_from_spec(spec)
spec.loader.exec_module(recount)


def rows(name):
    with (PACKET / name).open() as f:
        return list(csv.DictReader(f, delimiter='\t', quoting=csv.QUOTE_NONE))


class IdentityGateScopes(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-node115-identity-gate-scopes/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'candidates.tsv', 'missing.tsv', 'offline.log', 'other-owner.tsv', 'recount.py', 'summary.json'])
        named = set()
        for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines():
            digest, name = line.split('  ', 1)
            named.add(name)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)
        self.assertEqual(named, {p.name for p in PACKET.iterdir() if p.is_file()} - {'MANIFEST.sha256'})

    def test_summary_is_the_sum_of_the_tables(self):
        summary = json.loads((PACKET / 'summary.json').read_text())['components']
        missing, other = rows('missing.tsv'), rows('other-owner.tsv')
        self.assertEqual([(r['component'], r['address'], r['rule'], r['why']) for r in missing],
                         [(r['component'], r['address'], r['rule'], r['why']) for r in rows('candidates.tsv')])
        for comp, s in summary.items():
            for key, asked in (('missing', False), ('unanswered_candidates', True)):
                sel = [r for r in missing if r['component'] == comp and r['rule'].endswith('?') == asked]
                self.assertEqual(all((r['published'] == 'none') == asked for r in sel), True)
                self.assertEqual(s[key], {'functions': len(sel), 'bytes': sum(int(r['bytes']) for r in sel), 'equal_bytes': sum(int(r['equal_bytes']) for r in sel),
                                          'not_raw_equal': sum(r['differing'] != '0' for r in sel), 'open_bytes': sum(int(r['differing']) for r in sel),
                                          'open_bytes_outside_fields': 0})
            sel = [r for r in other if r['component'] == comp]
            self.assertEqual((s['other_owner']['functions'], s['other_owner']['bytes']), (len(sel), sum(int(r['bytes']) for r in sel)))
            self.assertTrue(all(r['published_owner'].split('/')[0] != comp for r in sel))
            parts = [s[k]['functions'] for k in ('other_owner', 'own_answer', 'own_weak', 'no_answer')]
            self.assertEqual(sum(parts), s['list']['functions'])

    def test_comparison_sees_changes_inside_and_outside_the_fields(self):
        self.assertEqual(recount.compare(b'abcdefgh', b'abcdefgh', [(2, 4)]), (8, 0, 0, 0))
        self.assertEqual(recount.compare(b'abXXefgh', b'abcdefgh', [(2, 4)]), (6, 2, 0, 1))
        self.assertEqual(recount.compare(b'Xbcdefgh', b'abcdefgh', [(2, 4)]), (7, 1, 1, 0))
        with self.assertRaises(ValueError):
            recount.compare(b'abc', b'abcd', [])


if __name__ == '__main__':
    unittest.main()
