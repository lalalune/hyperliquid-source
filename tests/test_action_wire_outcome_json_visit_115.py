"""RE-005 #3912. Static replay and corruption controls, Linux x86-64 node #115."""
from contextlib import redirect_stdout
import copy
import hashlib
import importlib.util
from io import StringIO
import json
import os
from pathlib import Path
import runpy
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-005-i3912-outcome-json-visit'
NODE = ROOT / 'artifacts/node/115/hl-node'


class Archives(unittest.TestCase):
    def test_archive_layout_and_hashes(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-005-i3912-outcome-json-visit/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'build.sh', 'check.py', 'drop.json', 'drop.rs', 'offline.log', 'outcome.rs', 'placed.bin', 'visit-placed.bin', 'visit.bin', 'visit.json', 'visit.py'])
        for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines():
            expected, file = line.split()
            self.assertEqual(hashlib.sha256((PACKET / file).read_bytes()).hexdigest(), expected)
        doc = json.loads((PACKET / 'visit.json').read_text())
        self.assertEqual(doc['target_sha256'], 'a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301')
        self.assertEqual(doc['target_sha256'], json.loads((PACKET / 'drop.json').read_text())['target_sha256'])
        self.assertEqual((PACKET / 'visit-placed.bin').stat().st_size, 1926)
        self.assertEqual((PACKET / 'placed.bin').stat().st_size, 374)


@unittest.skipUnless(NODE.exists() and NODE.stat().st_size > 1 << 20, 'requires hydrated #115')
@unittest.skipUnless(importlib.util.find_spec('elftools') and importlib.util.find_spec('capstone'),
                     'requires pyelftools and Capstone')
class StaticReplay(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cwd, path = os.getcwd(), list(sys.path)
        try:
            os.chdir(ROOT)
            cls.visit = runpy.run_path(str(PACKET / 'visit.py'))
        finally:
            os.chdir(cwd)
            sys.path[:] = path
        cls.drop = cls.visit['drop']
        cls.doc = json.loads((PACKET / 'visit.json').read_text())
        cls.drops = json.loads((PACKET / 'drop.json').read_text())
        cls.body = (PACKET / 'visit.bin').read_bytes()

    def test_full_replay(self):
        output = StringIO()
        with redirect_stdout(output):
            linked_drops = self.drop['check'](self.drops)
            linked_visit = self.visit['check'](self.doc, self.body)
        self.assertEqual((PACKET / 'placed.bin').read_bytes(), linked_drops)
        self.assertEqual((PACKET / 'visit-placed.bin').read_bytes(), linked_visit)
        self.assertEqual((PACKET / 'offline.log').read_text(), output.getvalue())

    def test_candidate_has_original_object_fields(self):
        row = self.doc['rows']['visitor']
        entry = self.visit['candidate'](row)
        self.assertTrue(entry['source']['path'].endswith('/visit.bin'))
        self.assertEqual(entry['source']['offset'], 0)
        self.assertNotEqual(entry['source']['body_sha256'], entry['target_body_sha256'])
        self.assertEqual(len(entry['relocations']), 61)
        self.assertTrue(all(self.body[f['offset']:f['offset']+4] == bytes(4)
                            for f in entry['relocations']))
        result = self.visit['R'].compare(self.body[:1926], (PACKET / 'visit-placed.bin').read_bytes(),
                                         entry['relocations'])
        self.assertTrue(result['relocation_qualified'])
        self.assertEqual(result['equal_non_relocation_bytes'], 1682)

    def test_shifted_table(self):
        doc = copy.deepcopy(self.doc)
        fields = doc['rows']['visitor']['fields']
        second, = [f for f in fields if f['offset'] == 269]
        self.assertEqual(second['addend'], 52)
        second['addend'] -= 4
        with redirect_stdout(StringIO()), self.assertRaises(AssertionError):
            self.visit['check'](doc, self.body)

    def test_swapped_variant_order(self):
        doc = copy.deepcopy(self.doc)
        labels, = [v for k, v in doc['rows']['field']['refs'] if k == 'strings' and len(v) == 13]
        labels[1], labels[2] = labels[2], labels[1]
        with redirect_stdout(StringIO()), self.assertRaises(AssertionError):
            self.visit['bind'](doc, self.body)

    def test_bad_landing_pad(self):
        row = copy.deepcopy(self.doc['rows']['visitor'])
        lsda = bytearray.fromhex(row['frame'][2])
        lsda[-1] ^= 1
        row['frame'][2] = lsda.hex()
        with self.assertRaisesRegex(ValueError, 'LSDA'):
            self.visit['verify'](0x44bd910, row, self.body)

    def test_local_cleanup_is_not_the_matching_peer(self):
        row = self.doc['rows']['1576']
        self.assertEqual(row['name'], self.doc['rows']['peer']['name'])
        self.assertEqual((row['size'], self.doc['rows']['peer']['size']), (1189, 789))
        with self.assertRaises(AssertionError):
            self.visit['verify'](0x44e35c0, row, self.body)

    def test_wrong_cursor_callee(self):
        with self.assertRaises(AssertionError):
            self.drop['placed'](0x230e5f0, self.drops['primary'], {48: 0x64df4a0, 167: 0x51dcbd0})

    def test_wrong_vote_tag(self):
        doc = copy.deepcopy(self.drops)
        table = doc['parent']['refs'][0][1]
        table[75], table[76] = table[76], table[75]
        with redirect_stdout(StringIO()), self.assertRaises(AssertionError):
            self.drop['check'](doc)


if __name__ == '__main__':
    unittest.main()
