import collections
import csv
import gzip
import hashlib
import io
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-001-node115-function-owners'
TARGET = ROOT / 'artifacts/node/115/hl-node'
SHA = 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301'


def table(name):
    return list(csv.DictReader(io.StringIO((PACKET / name).read_text()), delimiter='\t'))


class FunctionOwners(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.summary = json.loads((PACKET / 'summary.json').read_text())
        packed = (PACKET / 'owners.tsv.gz').read_bytes()
        if packed.startswith(b'version https://git-lfs'):
            raise unittest.SkipTest('owners.tsv.gz is a Git LFS pointer; run git lfs pull')
        text = gzip.decompress(packed).decode()
        cls.rows = list(csv.DictReader(io.StringIO(text), delimiter='\t'))
        cls.by = {r['start_va']: r for r in cls.rows}

    def test_every_function_has_one_row_and_a_reason(self):
        starts = [int(r['start_va'], 16) for r in self.rows]
        self.assertEqual(len(set(starts)), 135313)
        self.assertEqual(sum(int(r['size']) for r in self.rows), 82661417)
        components = {'component:' + c['id'] for c in json.loads((ROOT / 'research/components.json').read_text())['components']}
        for r in self.rows:
            self.assertEqual(int(r['end_va'], 16) - int(r['start_va'], 16), int(r['size']))
            self.assertTrue(r['evidence'])
            self.assertEqual(r['class'] == 'unknown', not r['owner'])
            if r['owner'].startswith('component:'):
                self.assertIn(r['owner'], components)
            elif r['owner']:
                self.assertIn(r['owner'].split(':')[0], ('crate', 'sysroot', 'native'))

    def test_totals_follow_from_the_rows(self):
        rules = collections.defaultdict(lambda: [0, 0, 0, 0])
        for r in self.rows:
            v, size = rules[f"{r['class']} {r['rule']}"], int(r['size'])
            v[0] += 1
            v[1] += size
            v[2] += r['compared'] == '0'
            v[3] += size * (r['compared'] == '0')
        self.assertEqual(dict(rules), self.summary['rules'])
        for r in table('per-owner.tsv'):
            mine = [x for x in self.rows if (x['owner'] or 'unknown') == r['owner']] if r['owner'].startswith('component:') else None
            if mine is not None:
                self.assertEqual(sum(x['class'] == 'proved' for x in mine), int(r['proved_functions']))
                self.assertEqual(sum(int(x['size']) for x in mine if x['class'] != 'proved'), int(r['other_bytes']))

    def test_derived_tables_agree_with_the_rows(self):
        dex = table('dex-registry-inventory.tsv')
        self.assertEqual({r['start_va'] for r in dex}, {r['start_va'] for r in self.rows if r['owner'] == 'component:dex-registry'})
        double = table('double-claims.tsv')
        self.assertEqual({r['start_va'] for r in double}, {r['start_va'] for r in self.rows if ' ' in r['inventories']})
        self.assertEqual(dict(collections.Counter(r['state'] for r in double)), self.summary['double_claims'])
        for r in double:
            self.assertEqual(r['state'].startswith('settled'), self.by[r['start_va']]['class'] == 'proved')
        moves = table('proposed-moves.tsv')
        self.assertEqual(dict(collections.Counter(r['kind'] for r in moves)), self.summary['moves'])
        self.assertEqual(len({r['window_id'] for r in moves}), len(moves))
        for r in moves:
            self.assertTrue(r['dependency'] or r['proposed_owner'] != 'component:' + r['component'])

    def test_unsettled_types_never_prove(self):
        types = {r['type']: r for r in table('type-owners.tsv')}
        for r in self.rows:
            if r['rule'] == 'own-type':
                self.assertNotRegex(r['evidence'], r'\((split|pattern|layer|payload-part|ambiguous|none)\)')
            if r['rule'] == 'type-unsettled':
                self.assertEqual(r['class'], 'lead')
        self.assertEqual(types['RawSignatureTracker']['owner'], 'component:l1-shared')

    def test_action_payloads_sit_under_the_action_decoder(self):
        types = {r['type']: r for r in table('type-owners.tsv')}
        evidence = table('payload-evidence.tsv')
        self.assertEqual({r['type'] for r in evidence}, {t for t, r in types.items() if r['basis'] in ('payload', 'payload-part')})
        direct = [r for r in evidence if r['result'] == 'payload']
        self.assertEqual(len(direct), 79)
        for r in direct:
            self.assertEqual(r['nearest_type_naming_callers'], 'DelayedAction+MultiSigPayload')
            self.assertEqual(types[r['type']]['owner'], 'component:action-wire')
            self.assertNotIn(r['basis_before'], ('file', 'path'))
        dispatch = collections.Counter(c for r in direct for c in r['direct_callers_of_decoders'].split())
        self.assertEqual(sum(n == 74 for n in dispatch.values()), 13)
        self.assertEqual(dispatch['0x2bd6140'], 74)  # registered as "Deserialize for Action"
        self.assertEqual(types['DelayedActionId']['basis'], 'split')

    def test_label_review_and_second_move_review(self):
        moves = [r for r in table('proposed-moves.tsv') if r['kind'] == 'label and component disagree']
        review = table('label-review.tsv')
        self.assertEqual([r['window_id'] for r in review], [r['window_id'] for r in moves])
        self.assertEqual(collections.Counter(r['code_evidence'] for r in review),
                         {'nothing in the code names a type': 268, 'name table of the type': 6})
        verdicts = table('move-review-2.tsv')
        self.assertEqual(collections.Counter(r['verdict'] for r in verdicts), {'moved': 189, 'kept': 6})
        moved = {r['window_id']: r for r in table('moved-windows.tsv')}
        for r in verdicts:
            if r['verdict'] == 'moved':
                self.assertEqual('component:' + moved[r['window_id']]['new_component'], r['owner'])

    def test_rejected_rules_assign_nothing(self):
        self.assertFalse({r['rule'] for r in self.rows} & {'type-table', 'derived-part'})
        for name in ('type-table (not used)', 'derived-part (not used)'):
            h = self.summary['hold_out'][name]
            self.assertLess(h['first_party_same_owner'], .5 * h['first_party'])

    def test_manifest(self):
        listed = dict(reversed(line.split('  ')) for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines())
        self.assertEqual(set(listed), {p.name for p in PACKET.iterdir() if p.is_file() and p.name != 'MANIFEST.sha256'})
        for name, digest in listed.items():
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    @unittest.skipUnless(TARGET.is_file() and TARGET.stat().st_size > 1 << 20, 'target binary is not present')
    def test_target_bytes_support_the_named_findings(self):
        sys.path.insert(0, str(PACKET))
        try:
            import decode
        finally:
            sys.path.remove(str(PACKET))
        image = decode.Image()
        bodies = []
        for start in (0x2bac580, 0x5479010, 0x44643f0):
            r = self.by[f'{start:#x}']
            bodies.append(image.read('.text', start, int(r['size'])))
        self.assertEqual({len(b) for b in bodies}, {969})
        for other in bodies[1:]:  # the same body apart from displacements
            self.assertLess(sum(a != b for a, b in zip(bodies[0], other)), 97)
        extents = {(a, b) for a, b, *_ in decode.extents()}
        for r in self.rows[::500]:
            self.assertIn((int(r['start_va'], 16), int(r['end_va'], 16)), extents)
        trackers = table('tracker-serializers.tsv')
        self.assertEqual(len(trackers), 60)
        self.assertIn('0x28a6990', {r['start_va'] for r in trackers})


if __name__ == '__main__':
    unittest.main()
