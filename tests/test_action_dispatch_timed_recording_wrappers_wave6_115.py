"""Checks for the partial RE-010-node115-timed-recording-wrappers-wave6 packet."""
from __future__ import annotations

import hashlib
import importlib.util
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research' / 'work-items' / 'RE-010-node115-timed-recording-wrappers-wave6'
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress  # noqa: E402
import x86_115 as X  # noqa: E402


class TimedRecordingWrappersWave6Test(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        spec = importlib.util.spec_from_file_location('tr_w6_verify', PACKET / 'verify.py')
        cls.mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.mod)
        cls.img = X.load_image()
        cls.doc = json.loads((PACKET / 'records.json').read_text())
        cls.blob = bytes.fromhex((PACKET / 'rebuilt.hex').read_text())

    def body(self, rec):
        return self.blob[rec['source_offset']:rec['source_offset'] + rec['source_length']]

    def check(self, rec, body, rels=None, copy=None):
        entry = self.mod.W2.load_entries()[(copy or rec['copy'], 11)]
        return self.mod.verify_wrapper(self.img, copy or rec['copy'], entry, rec['symbol'],
                                       body, rec['relocations'] if rels is None else rels)

    def test_manifest_and_fresh_rebuild(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-010-node115-timed-recording-wrappers-wave6/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'offline.log', 'rebuilt.hex', 'records.json', 'verify.py'])
        for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)
        blob, doc, lines = self.mod.build_all(self.img)
        self.assertEqual(blob, self.blob)
        self.mod.verify_report((PACKET / 'records.json').read_bytes(), doc)
        self.assertEqual('\n'.join(lines) + '\n', (PACKET / 'offline.log').read_text())

    def test_partial_signature_and_corruption_controls(self):
        self.assertEqual([r['copy'] for r in self.doc['records']], ['timed', 'recording'])
        for rec in self.doc['records']:
            self.assertEqual(rec['index'], 11)
            self.assertEqual(rec['size'], 2206)
            self.assertEqual(rec['non_relocation_difference_offsets'], self.mod.RESIDUAL)
            self.assertEqual(len(rec['relocations']), 17)
            self.assertFalse(rec['relocation_qualified'])
            self.assertFalse(rec['registered'])
            self.check(rec, self.body(rec))
        rec = self.doc['records'][0]
        masked = {i for r in rec['relocations'] for i in range(r['offset'], r['offset'] + 4)}
        nonrel = next(i for i in range(1, rec['size']) if i not in masked and i not in self.mod.RESIDUAL)
        for offset in (0, nonrel, self.mod.RESIDUAL[0]):
            bad = bytearray(self.body(rec))
            bad[offset] ^= 1
            with self.assertRaises(ValueError):
                self.check(rec, bytes(bad))
        with self.assertRaises(ValueError):
            self.check(rec, self.body(rec), copy='recording')
        moved = [dict(r) for r in rec['relocations']]
        moved[0]['offset'] += 1
        with self.assertRaises(ValueError):
            self.check(rec, self.body(rec), rels=moved)

    def test_link_callees_are_not_interchangeable(self):
        rec = self.doc['records'][0]
        changed = [dict(r) for r in rec['relocations']]
        finalize = next(r for r in changed if '8boundary8finalize17h' in r['symbol'])
        finalize['symbol'] = finalize['symbol'].replace('8boundary8finalize17h', 'main7request17h')
        with self.assertRaises(ValueError):
            self.check(rec, self.body(rec), rels=changed)
        missing = [r for r in rec['relocations'] if 'main7request17h' not in r['symbol']]
        with self.assertRaises(ValueError):
            self.check(rec, self.body(rec), rels=missing)

    def test_not_registered(self):
        windows = {w['id'] for w in byte_progress.load_registry(ROOT)['windows']}
        for rec in self.doc['records']:
            self.assertNotIn(rec['id'], windows)


if __name__ == '__main__':
    unittest.main()
