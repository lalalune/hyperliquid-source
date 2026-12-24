"""RE-004 (#3908): assets-p02 near-miss rebuilds registered as extent-mismatch comparisons."""
import hashlib
import importlib.util
import io
import json
import contextlib
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-004-i3908-p02v-assets-near-miss-extents'
REL = PACKET.relative_to(ROOT).as_posix()
# Matched since; the window now has the evidence of RE-005-i3912-register-asset2-content.
MATCHED = {0x46afc60}


def load():
    spec = importlib.util.spec_from_file_location('census_p02v', PACKET / 'census.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class P02vExtentMismatch(unittest.TestCase):
    def test_manifest(self):
        for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_verify(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            self.assertEqual(load().verify(), 0)
        self.assertIn('functions 9, all extent-mismatch: True', buf.getvalue())

    def test_registry_matches_records(self):
        records = json.loads((PACKET / 'records.json').read_text())['records']
        shard = json.loads((ROOT / 'research/byte-windows/assets-p02.json').read_text())['windows']
        mine = dict((w['start'], w) for w in shard if w['id'].startswith('node115-fp-i3908-p02v-')
                    and w['start'] not in MATCHED)
        self.assertEqual(len(mine), 8)
        pins = json.loads((ROOT / 'research/byte-windows.json').read_text())['evidence_sha256']
        for n in ('records.json', 'bodies.bin'):
            self.assertEqual(pins[REL + '/' + n], hashlib.sha256((PACKET / n).read_bytes()).hexdigest())
        for r in records:
            if int(r['start'], 16) in MATCHED:
                continue
            w = mine[int(r['start'], 16)]
            self.assertEqual(w['end'], int(r['end'], 16))
            self.assertEqual(w['comparison_mode'], 'extent-mismatch')
            self.assertIn('unmatched extent-mismatch candidate', w['label'])
            self.assertEqual((w['source']['offset'], w['source']['length'], w['source']['body_sha256']),
                             (r['source_offset'], r['source_length'], r['source_body_sha256']))
            self.assertNotEqual(w['end'] - w['start'], r['source_length'])


if __name__ == '__main__':
    unittest.main()
