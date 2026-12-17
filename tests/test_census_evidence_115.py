"""RE-002 #3929: authenticate repeat observations without hiding conflicts."""
import copy
import importlib.util
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
from byte_progress import load_registry
from census_evidence import IndexedSourceEvidence, LinkedSourceEvidence

PACKETS = (
    ('RE-002-i3929-dep-coverage-wave1', 'node115-i3929-dw1-'),
    ('RE-002-i3929-serde-content-visitor-census', 'node115-i3929-sq-'),
    ('RE-002-i3929-http-h2-hyper-tls-census', 'node115-i3929-h2-'),
    ('RE-002-node115-collections-monomorph-census', 'node115-coll-w12-'),
)
INDEXED_REPORTS = (
    'RE-010-alt-action-deserializers/comparison.json',
    'RE-005-node115-reuse-callee-audit/first-decoder-record.json',
)


class CensusEvidence115Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.registry = load_registry(ROOT)
        cls.items = ROOT / 'research/work-items'
        cls.indexed_docs = {
            cls.items / relative: json.loads((cls.items / relative).read_bytes())
            for relative in INDEXED_REPORTS
        }

    def owned(self, prefix):
        return {(w['start'], w['end']): w for w in self.registry['windows']
                if w.get('id', '').startswith(prefix)}

    def peer(self, name, prefix):
        cls = LinkedSourceEvidence if name == PACKETS[2][0] else IndexedSourceEvidence
        return cls(ROOT, self.registry, self.items / name, prefix)

    def test_indexed_sources_and_prior_owners(self):
        for name, prefix, expected in (
                (PACKETS[0][0], PACKETS[0][1], 42),
                (PACKETS[1][0], PACKETS[1][1], 584)):
            with self.subTest(packet=name):
                peer = self.peer(name, prefix)
                owned = self.owned(prefix)
                accepted = []
                for report, doc in self.indexed_docs.items():
                    for i, row in enumerate(doc['records']):
                        owner = owned.get((row['start'], row['end']))
                        if peer.repeat(report, doc, row, owner):
                            accepted.append((report, i, row, owner))
                self.assertEqual(len(accepted), expected)
                report, _, row, owner = accepted[0]
                doc = self.indexed_docs[report]
                for changed in (
                        dict(row, start=row['start'] + 1),
                        dict(row, end=row['end'] + 1),
                        dict(row, id='competing-claim'),
                        dict(row, source=row['source'] + 1),
                        dict(row, basis='unsupported'),
                        dict(row, basis=row['start'] + 1)):
                    self.assertFalse(peer.repeat(report, doc, changed, owner))
                self.assertFalse(peer.repeat(report, dict(doc, target_sha256='0' * 64), row, owner))
                self.assertFalse(peer.repeat(report, doc, row, dict(owner, id='other-owner')))
                source = doc['sources'][row['source']]
                for changed in (
                        dict(source, source_body_sha256='0' * 64),
                        dict(source, source_offset=source['source_offset'] + 1),
                        dict(source, relocations=source['relocations'][:-1])):
                    bad = copy.deepcopy(doc)
                    bad['sources'][row['source']] = changed
                    self.assertFalse(peer.repeat(report, bad, row, owner))
                raw = peer.cache[peer.ARCHIVE]
                off = source['source_offset']
                peer.cache[peer.ARCHIVE] = raw[:off] + bytes([raw[off] ^ 1]) + raw[off + 1:]
                self.assertFalse(peer.repeat(report, doc, row, owner))
                peer.cache[peer.ARCHIVE] = raw
                self.assertTrue(peer.repeat(report, doc, row, owner))
                prior_owners = sum(
                    current['source']['body_sha256'] != peer.originals[(old['start'], old['end'])]['source_body_sha256']
                    for _, _, old, current in accepted)
                if name == PACKETS[1][0]:
                    self.assertGreater(prior_owners, 0)
                    old, current = next(
                        (old, current) for _, _, old, current in accepted
                        if current['source']['body_sha256'] != peer.originals[
                            (old['start'], old['end'])]['source_body_sha256']
                        and 'path' not in current.get('prior_candidate', {}))
                    original = peer.originals[old['start'], old['end']]
                    self.assertTrue(peer.owns_original(current, original))
                    for key in ('id', 'start', 'end', 'target_body_sha256'):
                        bad = copy.deepcopy(current)
                        bad['prior_candidate'][key] = 'different'
                        self.assertFalse(peer.owns_original(bad, original))
                    bad = copy.deepcopy(current)
                    bad['prior_candidate'] = bad
                    self.assertFalse(peer.owns_original(bad, original))

    def test_reader_jump_tables_and_mutations(self):
        name, prefix = PACKETS[0]
        peer = self.peer(name, prefix)
        owned = self.owned(prefix)
        accepted = []
        for relative in IndexedSourceEvidence.REPORTS:
            if '-readers/' not in relative:
                continue
            report = ROOT / relative
            doc = json.loads(report.read_bytes())
            for row in doc['records']:
                if peer.repeat(report, doc, row, owned.get((row['start'], row['end']))):
                    accepted.append((report, doc, row))
        self.assertEqual({row['start'] for _, _, row in accepted},
                         {0x33f1200, 0x3485df0, 0x4c201a0})
        report, doc, row = accepted[0]
        owner = owned[row['start'], row['end']]
        self.assertTrue(peer.repeat(report, doc, row, owner))
        for changed in (
                dict(row, sha256='0' * 64),
                dict(row, raw_equal=row['raw_equal'] + 1),
                dict(row, outside=row['outside'] + 1),
                dict(row, model=len(doc['models']))):
            self.assertFalse(peer.repeat(report, doc, changed, owner))
        for mutate in (
                lambda model: model.update(body=model['body'][:-2]),
                lambda model: model['fields'][0].update(kind=99),
                lambda model: model['fields'].pop(),
                lambda model: next(f for f in model['fields'] if 'table' in f)['table'].__setitem__(-1, -1),
                lambda model: next(f for f in model['fields'] if 'table' in f).update(addend=4)):
            bad = copy.deepcopy(doc)
            mutate(bad['models'][row['model']])
            self.assertFalse(peer.repeat(report, bad, row, owner))

    def test_linked_sources_and_mutations(self):
        peer = self.peer(*PACKETS[2])
        owned = self.owned(PACKETS[2][1])
        accepted = []
        for relative in sorted(peer.LINKED):
            report = ROOT / relative
            doc = json.loads(report.read_bytes())
            for index, row in enumerate(doc['records']):
                owner = owned.get((row['start'], row['end']))
                if peer.linked(report, doc, row, owner):
                    accepted.append((report, doc, index, row, owner))
        self.assertEqual(len(accepted), 56)
        report, doc, index, row, owner = accepted[0]
        self.assertTrue(peer.linked(report, doc, row, owner))
        for changed in (
                dict(row, id='other-id'),
                dict(row, start=row['start'] + 1),
                dict(row, end=row['end'] + 1),
                dict(row, sha256='0' * 64),
                dict(row, prior_sha256='0' * 64),
                dict(row, unlinked_sha256='0' * 64)):
            self.assertFalse(peer.linked(report, doc, changed, owner))
        self.assertFalse(peer.linked(report, dict(doc, target_sha256='0' * 64), row, owner))
        self.assertFalse(peer.linked(report, doc, row, dict(owner, id='other-id')))
        build = row['builds'][0]
        for changed in (
                dict(build['source'], offset=build['source']['offset'] + 1),
                dict(build['source'], body_sha256='0' * 64),
                dict(build['source'], path='unpinned/body.bin')):
            bad = copy.deepcopy(doc)
            bad['records'][index]['builds'][0]['source'] = changed
            self.assertFalse(peer.linked(report, bad, bad['records'][index], owner))
        bad = copy.deepcopy(doc)
        bad['records'][index]['builds'][0]['fields'][0][1] = 99
        self.assertFalse(peer.linked(report, bad, bad['records'][index], owner))
        for changed in (
                dict(build['relocations'], pointer=['records', -1, 'relocations']),
                dict(build['relocations'], path='unpinned/census.json')):
            bad = copy.deepcopy(doc)
            bad['records'][index]['builds'][0]['relocations'] = changed
            self.assertFalse(peer.linked(report, bad, bad['records'][index], owner))
        relative = report.relative_to(ROOT).as_posix()
        old_registry = peer.registry
        peer.registry = dict(old_registry, evidence_sha256={
            **old_registry['evidence_sha256'], relative: '0' * 64})
        self.assertFalse(peer.linked(report, doc, row, owner))
        peer.registry = old_registry

    def test_evm_repeat_and_mutations(self):
        peer = self.peer(*PACKETS[2])
        relative = 'research/work-items/RE-011-node115-evm-rpc-identity-batch-8/records.json'
        report = ROOT / relative
        doc = json.loads(report.read_bytes())
        row = next(r for r in doc['records'] if r['start'] == 0x2d10d80)
        owner = self.owned(PACKETS[2][1])[row['start'], row['end']]
        self.assertTrue(peer.evm_repeat(report, doc, row, owner))
        for changed in (
                dict(row, start=row['start'] + 1),
                dict(row, source_offset=row['source_offset'] + 1),
                dict(row, source_body_sha256='0' * 64),
                dict(row, target_body_sha256='0' * 64),
                dict(row, fde=dict(row['fde'], start=row['start'] + 1))):
            self.assertFalse(peer.evm_repeat(report, doc, changed, owner))
        self.assertFalse(peer.evm_repeat(report, doc, row, dict(owner, id='other-id')))
        bad = copy.deepcopy(row)
        bad['relocations'][0]['addend'] += 4
        self.assertFalse(peer.evm_repeat(report, doc, bad, owner))
        bad = copy.deepcopy(row)
        bad['comparison']['raw_equal_bytes'] += 1
        self.assertFalse(peer.evm_repeat(report, doc, bad, owner))
        source_relative = relative.rsplit('/', 1)[0] + '/bodies.bin'
        raw = peer.cache[source_relative]
        off = row['source_offset']
        peer.cache[source_relative] = raw[:off] + bytes([raw[off] ^ 1]) + raw[off + 1:]
        self.assertFalse(peer.evm_repeat(report, doc, row, owner))
        peer.cache[source_relative] = raw
        self.assertTrue(peer.evm_repeat(report, doc, row, owner))

    def test_collections_specific_repeats_and_mutations(self):
        path = self.items / PACKETS[3][0] / 'census.py'
        spec = importlib.util.spec_from_file_location('collections_repeat_evidence_test', path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        peer = self.peer(*PACKETS[3])
        peer.load_originals()
        owner = self.owned(PACKETS[3][1])[0x2ef3770, 0x2ef37fe]
        original = peer.originals[owner['start'], owner['end']]
        report = self.items / 'RE-012-i3921-info-api-rebuild-time-helper/helpers.json'
        row = next(row for row in json.loads(report.read_bytes())
                   if row.get('id') == owner['id'])
        self.assertTrue(module.repeats_helper_snapshot(report, row, owner, original))
        for changed in (
                dict(row, id='other-owner'),
                dict(row, target_body_sha256='0' * 64),
                dict(row, source=dict(row['source'], offset=row['source']['offset'] + 1)),
                dict(row, prior_candidate={})):
            self.assertFalse(module.repeats_helper_snapshot(report, changed, owner, original))

        report = self.items / 'RE-010-i3919-exchange-ownership-link-merge/observations.json'
        doc = json.loads(report.read_bytes())
        self.assertEqual(doc['target_sha256'], IndexedSourceEvidence.TARGET)
        row = doc['windows'][0]
        original = peer.originals[int(row['start'], 16), int(row['end'], 16)]
        self.assertTrue(module.repeats_target_observation(report, row, original))
        self.assertFalse(module.repeats_target_observation(
            report, dict(row, source='candidate.bin'), original))
        bad = copy.deepcopy(row)
        bad['rows'][0][1] = '00'
        self.assertFalse(module.repeats_target_observation(report, bad, original))

    def test_census_verifiers_leave_no_owned_interval_occupied(self):
        for name, prefix in PACKETS:
            with self.subTest(packet=name):
                path = self.items / name / 'census.py'
                spec = importlib.util.spec_from_file_location(name + '_evidence_test', path)
                module = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(module)
                occupied = module.load_occupied_intervals()
                for start, end in self.owned(prefix):
                    self.assertFalse(module.overlaps_any(occupied, start, end), hex(start))


if __name__ == '__main__':
    unittest.main()
