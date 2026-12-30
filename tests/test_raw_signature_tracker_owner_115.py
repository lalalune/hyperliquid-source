"""The `name`, `hsc`, `i` writers of node #115 belong to l1-shared (RawSignatureTracker)."""
import collections
import csv
import hashlib
import importlib.util
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-001-node115-raw-signature-tracker-owner'
TARGET = ROOT / 'artifacts/node/115/hl-node'
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress  # noqa: E402

UNREGISTERED = set()
# Encoders of the same type that load no key string, so writers.tsv does not list them (README).
VEC_WRITERS = {0x28a8660, 0x36855e0, 0x5370ba0}


class RawSignatureTrackerOwner(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with (PACKET / 'writers.tsv').open() as fh:
            cls.rows = {int(r['start_va'], 16): r for r in csv.DictReader(fh, delimiter='\t')}

    def test_table(self):
        self.assertEqual(len(self.rows), 60)
        self.assertEqual(set(collections.Counter((r['held_by'], r['field_offset'], r['format']) for r in self.rows.values()).values()), {3})
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-node115-raw-signature-tracker-owner/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'links.py', 'offline.log', 'writers.tsv'])
        self.assertEqual(sum(r['basis'] == 'offset' for r in self.rows.values()), 42)

    def test_registered_windows_are_l1_shared(self):
        windows = {w['start']: w for w in byte_progress.load_registry(ROOT)['windows'] if w['start'] in self.rows}
        self.assertLessEqual(set(self.rows) - UNREGISTERED, set(windows))
        for start, w in windows.items():
            self.assertEqual((w['component'], w.get('dependency'), w['end'] - start), ('l1-shared', None, int(self.rows[start]['size'])), hex(start))
        for w in byte_progress.load_registry(ROOT)['windows']:
            if w['start'] in VEC_WRITERS and w.get('target') == 'node115':
                self.assertEqual((w['component'], w['end'] - w['start']), ('l1-shared', 903), hex(w['start']))

    @unittest.skipUnless(TARGET.is_file() and TARGET.stat().st_size > 1 << 20, 'node #115 binary required')
    def test_links_and_a_wrong_offset(self):
        spec = importlib.util.spec_from_file_location('raw_signature_tracker_links', PACKET / 'links.py')
        links = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(links)
        tsv, summary = links.build()
        self.assertEqual((PACKET / 'writers.tsv').read_text(), tsv)
        self.assertEqual(dict(summary)['writers linked by field offset'], 42)
        with self.assertRaises(ValueError):  # the neighbouring field is not what this method gets
            links.Links().instruction(0x44d7b10, 0x44d7daa, 'lea r13, [r14 + 0xf0]')

    def test_manifest(self):
        listed = dict(reversed(line.split('  ')) for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines())
        self.assertEqual(set(listed), {p.name for p in PACKET.iterdir() if p.is_file()} - {'MANIFEST.sha256'})
        for name, sha in listed.items():
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), sha, name)


if __name__ == '__main__':
    unittest.main()
