"""RE-002-node115-data-objects-rerun: compiled data objects registered as node #115 data windows."""
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-002-node115-data-objects-rerun'
TAIL = '-data-objects-rerun.json'


def load():
    """verify.py of the packet; the plain module names it imports must not leak into other tests."""
    path, saved = list(sys.path), sys.modules.pop('scan', None)
    spec = importlib.util.spec_from_file_location('data_objects_rerun_verify', PACKET / 'verify.py')
    module = importlib.util.module_from_spec(spec)
    try:
        spec.loader.exec_module(module)
    finally:
        sys.path[:] = path
        sys.modules.pop('scan', None)
        if saved is not None:
            sys.modules['scan'] = saved
    return module


class DataObjectsRerun(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.verify = load()
        cls.node = cls.verify.Node()
        cls.rel = cls.node.relocations()
        cls.doc = json.loads((PACKET / 'records.json').read_text())
        cls.blob = (PACKET / 'data.bin').read_bytes()
        cls.results = json.loads((PACKET / 'results.json').read_text())

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-node115-data-objects-rerun/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'builds.txt', 'data.bin', 'offline.log', 'records.json', 'register.py', 'rerun.py', 'results.json', 'verify.py'])
        for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_objects_against_node(self):
        counts = self.verify.check(self.doc, self.blob, self.node, self.rel)
        self.assertEqual((counts['objects'], counts['bytes']), (self.results['records'], self.results['bytes']))

    def test_changed_inputs_are_refused(self):
        self.assertEqual(self.verify.controls(self.doc, self.blob, self.node, self.rel), 7)

    def test_registry_rows(self):
        index = json.loads((ROOT / 'research/data-windows.json').read_text())
        rows, others = {}, []
        for path in index['shards']:
            windows = json.loads((ROOT / path).read_text())['data_windows']
            if path.endswith(TAIL):
                rows.update({w['address']: w for w in windows})
            else:
                others += [(w['address'], w['address'] + w['size']) for w in windows]
        # Another packet may have registered the same object; each is registered once.
        elsewhere = {r['address'] for r in self.doc['records'] if (r['address'], r['address'] + r['size']) in others}
        self.assertEqual(sorted({*rows, *elsewhere}), [r['address'] for r in self.doc['records']])
        self.assertFalse(elsewhere & set(rows))
        for i, record in enumerate(self.doc['records']):
            if record['address'] in elsewhere:
                continue
            w = rows[record['address']]
            self.assertEqual((w['size'], w['section'], w['component'], w.get('dependency'), w['source']['offset'], w['target_body_sha256']),
                             (record['size'], record['section'], record['component'], record['dependency'], record['offset'], record['sha256']))
            self.assertEqual((w['relocations'] or {}).get('pointer'), ['records', i, 'relocations'] if record['relocations'] else None)
        spans = sorted(others + [(r['address'], r['address'] + r['size'], 1) for r in self.doc['records']
                                 if r['address'] not in elsewhere])
        end, mine = 0, False       # of the span that reaches furthest so far
        for span in spans:
            if span[0] < end:
                self.assertFalse(mine or len(span) == 3, f'{span[0]:#x} is registered twice')
            if span[1] > end:
                end, mine = span[1], len(span) == 3


if __name__ == '__main__':
    unittest.main()
