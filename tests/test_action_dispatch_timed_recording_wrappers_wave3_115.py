"""Checks for RE-010-node115-timed-recording-wrappers-wave3."""
from __future__ import annotations

import hashlib
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research' / 'work-items' / 'RE-010-node115-timed-recording-wrappers-wave3'
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress  # noqa: E402
import x86_115 as X  # noqa: E402


class TimedRecordingWrappersWave3Test(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location('tr_w3_verify', PACKET / 'verify.py')
        cls.mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.mod)
        cls.img = X.load_image()
        cls.doc = json.loads((PACKET / 'records.json').read_text())
        cls.blob = bytes.fromhex((PACKET / 'rebuilt.hex').read_text())

    def check(self, rec, body, rels=None, copy=None, index=None):
        copy, index = copy or rec['copy'], rec['index'] if index is None else index
        entry = self.mod.W2.load_entries()[(copy, index)]
        return self.mod.verify_wrapper(self.img, copy, rec['build_group'], index, entry, rec['symbol'],
                                       body, rec['relocations'] if rels is None else rels)

    def body(self, rec):
        return self.blob[rec['source_offset']:rec['source_offset'] + rec['source_length']]

    def test_manifest_and_fresh_rebuild(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-010-node115-timed-recording-wrappers-wave3/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'offline.log', 'rebuilt.hex', 'records.json', 'relocation-review/README.md', 'relocation-review/replay.log', 'verify.py'])
        for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)
        blob, doc, lines = self.mod.build_all(self.img)
        self.assertEqual(blob, self.blob)
        self.mod.verify_report((PACKET / 'records.json').read_bytes(), doc)
        self.assertEqual('\n'.join(lines) + '\n', (PACKET / 'offline.log').read_text())

    def test_report_checks_both_references_to_the_same_module(self):
        verify = self.mod.verify_report
        archived = (PACKET / 'records.json').read_bytes()
        self.assertEqual(verify(archived, self.doc), {})
        doc = json.loads(archived)
        old, new = '16127630586317816639', '10626539269407320459'
        fields = [rel for row in doc['records'] for rel in row['relocations']]
        module = [r for r in fields if r['symbol'].endswith('.llvm.' + old)]
        self.assertEqual(len(module), 2 * len(doc['records']))
        for r in module:
            r['symbol'] = r['symbol'].removesuffix(old) + new
        self.assertEqual(verify(archived, doc), {old: new})
        with self.assertRaisesRegex(ValueError, 'noncanonical'):
            verify(archived + b' ', doc)

        def reject(row, key, value):
            saved, row[key] = row[key], value
            with self.assertRaises(ValueError):
                verify(archived, doc)
            row[key] = saved

        first = module[0]
        for suffix in (old, '0' + new, str(1 << 64), 'x'):
            reject(first, 'symbol', first['symbol'].removesuffix(new) + suffix)
        reject(first, 'symbol', module[1]['symbol'])
        reject(first, 'target_va', first['target_va'] + 1)
        reject(first, 'offset', first['offset'] + 1)
        reject(doc['records'][0], 'source_body_sha256', '0' * 64)
        stable = next(r for r in fields if r['symbol'].endswith('.llvm.7858585649275580724'))
        reject(stable, 'symbol', stable['symbol'].replace('7858585649275580724', '8'))
        for r in module:
            r['symbol'] = r['symbol'].removesuffix(new) + '7858585649275580724'
        with self.assertRaisesRegex(ValueError, 'colliding'):
            verify(archived, doc)

    def test_corruption_is_rejected(self):
        for rec in self.doc['records']:
            self.check(rec, self.body(rec))
        rec = self.doc['records'][0]
        bad = bytearray(self.body(rec))
        bad[0] ^= 1
        with self.assertRaises(ValueError):
            self.check(rec, bytes(bad))
        with self.assertRaises(ValueError):
            self.check(rec, self.body(rec), copy='recording')
        moved = [dict(r) for r in rec['relocations']]
        moved[0]['offset'] += 1
        with self.assertRaises(ValueError):
            self.check(rec, self.body(rec), rels=moved)

    def test_handler_is_not_interchangeable(self):
        rec = next(r for r in self.doc['records'] if r['index'] == 9)
        entry = dict(self.mod.W2.load_entries()[('timed', 9)], handler=0x59DA050)
        with self.assertRaises(ValueError):
            self.mod.verify_wrapper(self.img, 'timed', 'account-wrappers', 9, entry, rec['symbol'],
                                    self.body(rec), rec['relocations'])

    def test_registered(self):
        windows = {w['id']: w for w in byte_progress.load_registry(ROOT)['windows']}
        for rec in self.doc['records']:
            window = windows[rec['id']]
            self.assertEqual((window['start'], window['end']), (rec['start'], rec['end']))


if __name__ == '__main__':
    unittest.main()
