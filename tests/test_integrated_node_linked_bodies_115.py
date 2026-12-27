import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-002-node115-integrated-node-linked-bodies'
spec = importlib.util.spec_from_file_location('linked_bodies_115', PACKET / 'linked_bodies.py')
linked = importlib.util.module_from_spec(spec)
spec.loader.exec_module(linked)


class IntegratedNodeLinkedBodies(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = json.loads((PACKET / 'records.json').read_text())
        cls.target = linked.Elf(linked.TARGET)

    def test_manifest(self):
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (PACKET / "MANIFEST.sha256").read_text().splitlines() if line.strip()), ['README.md', 'linked_bodies.py', 'offline.log', 'records.json'])
        for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines():
            want, name = line.split('  ', 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), want, name)

    def test_recorded_matches_replay_on_target(self):
        self.assertEqual(len(self.target.fdes), 135313)
        self.assertGreater(linked.check(self.doc, self.target), 0)

    def test_release_totals(self):
        own = [v for k, v in self.doc['runs']['release']['groups'].items() if k.startswith('own/')]
        self.assertEqual([sum(v[k] for v in own) for k in ('functions', 'masked', 'consistent')], [1451, 19, 4])

    def test_changes_are_rejected(self):
        def body(run):
            hit = run['first_party_hits'][0]
            hit['masked_body'] = ('00' if hit['masked_body'][:2] != '00' else '01') + hit['masked_body'][2:]

        def address(run):
            hit = run['first_party_hits'][0]
            hit['first_target'] = hex(int(hit['first_target'], 16) + 16)

        def total(run):
            run['groups']['own/large']['consistent'] += 1
        for change in (body, address, total):
            doc = copy.deepcopy(self.doc)
            change(doc['runs']['release'])
            with self.subTest(change.__name__), self.assertRaises(ValueError):
                linked.check(doc, self.target)

    def test_other_enum_with_equal_code_is_not_counted(self):
        hit = next(h for h in self.doc['runs']['release']['first_party_hits'] if 'ChainDisplay' in h['symbol'])
        self.assertEqual((hit['first_target'], hit['consistent_targets']), ('0x5aabaf0', []))

    def test_callee_must_be_a_surviving_pair(self):
        pairs = {1: {10}}
        self.assertTrue(linked.same_reference(('function', 1), ('function', 10), pairs))
        self.assertFalse(linked.same_reference(('function', 1), ('function', 11), pairs))
        self.assertFalse(linked.same_reference(('import', 'memcpy'), ('import', 'memmove'), pairs))
        self.assertFalse(linked.same_reference(('unresolved', 1), ('unresolved', 1), pairs))


if __name__ == '__main__':
    unittest.main()
