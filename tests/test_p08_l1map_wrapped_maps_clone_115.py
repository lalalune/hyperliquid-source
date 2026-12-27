"""Check the rebuilt clone of a value with two wrapped maps against node 115 and the registry shard."""
import hashlib
import json
import runpy
import subprocess
import sys
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))  # tests/, for replaced_rows
from replaced_rows import DEPENDENCY_WAVES, unfilled  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
ITEM = ROOT/'research/work-items/RE-001-node115-p08-l1map-wrapped-maps-clone'


class WrappedMapsClone(unittest.TestCase):
    def run_script(self, name):
        out = subprocess.run([sys.executable, '-B', str(ITEM/name)], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stderr[-2000:])
        return out.stdout

    def test_stored_bodies_still_equal_the_node(self):
        totals = json.loads(self.run_script('rebuild.py').strip().splitlines()[-1])
        self.assertEqual((totals['windows'], totals['bytes']), (2, 790))

    def test_shard_matches_records(self):
        # register.py (check only) compares the shard text with the rows it writes. The
        # RE-002-i11390-rust-alloc-relocations-wave2 fill later replaced those rows and kept
        # each whole as prior_candidate, so make the same checks on the rows as registered.
        reg = runpy.run_path(str(ITEM/'register.py'), run_name='p08_register')
        text = (ROOT/reg['SHARD']).read_text()
        doc = json.loads(text)
        self.assertEqual(text, json.dumps(doc, separators=(',', ':'), ensure_ascii=False)+'\n')
        self.assertEqual(doc['schema_version'], 1)
        rows = [unfilled(w, DEPENDENCY_WAVES) for w in doc['windows']]
        foreign = [w for w in rows if not w['evidence'].startswith(reg['ITEM']+'/')
                   and not w['source']['path'].startswith(reg['ITEM']+'/')]
        mine = reg['windows'](ROOT)
        self.assertEqual(len(mine), 2)
        self.assertEqual(rows, mine+foreign)
        registry = json.loads((ROOT/'research/byte-windows.json').read_text())
        self.assertIn(reg['SHARD'], registry['shards'])
        for name in ('records.json', 'bodies.bin'):
            path = reg['ITEM']+'/'+name
            self.assertEqual(registry['evidence_sha256'].get(path), hashlib.sha256((ROOT/path).read_bytes()).hexdigest(), path)

    def test_operands(self):
        report = json.loads((ITEM/'records.json').read_text())
        self.assertEqual([(r['start'], r['end']) for r in report['records']], [(0x5208e20, 0x5208f6c), (0x561a000, 0x561a1ca)])
        for record in report['records']:
            calls = [o.get('destination') for o in record['operands']]
            self.assertEqual(calls[:3], ['0x522f620', '0x5854330', '0x521b4d0'])

    def test_manifest(self):
        for line in (ITEM/'MANIFEST.sha256').read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((ITEM/name).read_bytes()).hexdigest(), digest, name)


if __name__ == '__main__':
    unittest.main()
