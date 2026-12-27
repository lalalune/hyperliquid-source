import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-002-node115-integrated-node-windows'
spec = importlib.util.spec_from_file_location('integrated_node_windows_115', PACKET / 'windows.py')
windows = importlib.util.module_from_spec(spec)
spec.loader.exec_module(windows)


class IntegratedNodeWindows(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = json.loads((PACKET / 'records.json').read_text())
        cls.blob = (PACKET / 'bodies.bin').read_bytes()
        cls.target = windows.linked.Elf(windows.linked.TARGET)

    def test_manifest(self):
        entries = []
        for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines():
            if not line.strip():
                continue
            want, name = line.split('  ', 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), want, name)
            entries.append(name)
        # The exact entry list, so a dropped line replaced by a duplicate cannot pass.
        self.assertEqual(
            sorted(entries),
            ['README.md', 'bodies.bin', 'offline.log', 'records.json', 'windows.py'],
        )
        self.assertEqual(len(entries), 5)

    def test_records_match_target(self):
        self.assertEqual(windows.check(self.doc, self.blob, self.target), (32, 12779))
        self.assertTrue(all(r['end'] - r['start'] >= 32 for r in self.doc['records']))

    def test_changes_are_rejected(self):
        row = next(i for i, r in enumerate(self.doc['records']) if r['relocations'])

        def code(record, blob):
            patched = {r['offset'] + i for r in record['relocations'] for i in range(r['width'])}
            at = record['source_offset'] + next(i for i in range(64) if i not in patched)
            blob[at] ^= 1
            size = record['end'] - record['start']
            body = blob[record['source_offset']:record['source_offset'] + size]
            record['source_body_sha256'] = hashlib.sha256(body).hexdigest()

        def address(record, blob):
            record['start'] += 16
            record['end'] += 16

        def relocation(record, blob):
            record['relocations'].pop()
        for change in (code, address, relocation):
            doc, blob = copy.deepcopy(self.doc), bytearray(self.blob)
            change(doc['records'][row], blob)
            with self.subTest(change.__name__), self.assertRaises(ValueError):
                windows.check(doc, bytes(blob), self.target)


if __name__ == '__main__':
    unittest.main()
