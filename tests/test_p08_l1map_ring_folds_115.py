"""Check the rebuilt VecDeque ring folds of L1Map copies against node 115 and the registry shard."""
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
ITEM = ROOT/'research/work-items/RE-001-node115-p08-l1map-ring-folds'
OPS = ROOT/'research/work-items/RE-001-node115-alt-l1map-ops'


class L1MapRingFolds(unittest.TestCase):
    def run_script(self, name):
        out = subprocess.run([sys.executable, '-B', str(ITEM/name)], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stderr[-2000:])
        return out.stdout

    def test_stored_bodies_still_equal_the_node(self):
        totals = json.loads(self.run_script('rebuild.py').strip().splitlines()[-1])
        self.assertEqual((totals['windows'], totals['bytes'], totals['relocation_fields']), (4, 1803, 12))

    def test_shard_matches_records(self):
        # register.py (check only) compares the shard text with the rows it writes. The
        # RE-002-i11390-rust-core-relocations-wave2/3 fills later replaced those rows and kept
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
        self.assertEqual(len(mine), 4)
        self.assertEqual(rows, mine+foreign)
        registry = json.loads((ROOT/'research/byte-windows.json').read_text())
        self.assertIn(reg['SHARD'], registry['shards'])
        for name in ('records.json', 'bodies.bin'):
            path = reg['ITEM']+'/'+name
            self.assertEqual(registry['evidence_sha256'].get(path), hashlib.sha256((ROOT/path).read_bytes()).hexdigest(), path)

    def test_disjoint_from_ops_packet(self):
        mine = {r['start'] for r in json.loads((ITEM/'records.json').read_text())['records']}
        ops = {r['start'] for r in json.loads((OPS/'records.json').read_text())['records']}
        self.assertEqual(mine, {0x4fd08d0, 0x4fd1610, 0x4fd3220, 0x4fd4370})
        self.assertFalse(mine & ops)

    def test_manifest(self):
        for line in (ITEM/'MANIFEST.sha256').read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((ITEM/name).read_bytes()).hexdigest(), digest, name)


if __name__ == '__main__':
    unittest.main()
