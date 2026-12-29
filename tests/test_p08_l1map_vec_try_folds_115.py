"""Check the rebuilt VecDeque fold and try_fold helpers of two VecDeque copies against node 115 and the registry shard."""
import hashlib
import importlib.util
import json
import subprocess
import sys
import unittest
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent))  # tests/, for replaced_rows
from replaced_rows import DEPENDENCY_WAVES, unfilled  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
ITEM = ROOT/'research/work-items/RE-001-node115-p08-l1map-vec-try-folds'
RINGS = ROOT/'research/work-items/RE-001-node115-p08-l1map-ring-folds'
OPS = ROOT/'research/work-items/RE-001-node115-alt-l1map-ops'


class L1MapVecTryFolds(unittest.TestCase):
    def run_script(self, name):
        out = subprocess.run([sys.executable, '-B', str(ITEM/name)], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stderr[-2000:])
        return out.stdout

    def test_stored_bodies_still_equal_the_node(self):
        totals = json.loads(self.run_script('rebuild.py').strip().splitlines()[-1])
        self.assertEqual((totals['windows'], totals['bytes']), (11, 5439))

    def test_shard_matches_records(self):
        # register.py compares the shard text with the rows it writes. The rust-core relocation wave later
        # filled these rows from node #115 and kept each whole as prior_candidate, so compare the rows as this
        # packet registered them; the wave's own test recomputes the filled bodies.
        spec = importlib.util.spec_from_file_location('p08_vec_try_folds_register', ITEM/'register.py')
        reg = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(reg)
        stored = json.loads((ROOT/reg.SHARD).read_text())
        self.assertEqual(set(stored), {'schema_version', 'windows'})
        self.assertEqual(stored['schema_version'], 1)
        rows = [unfilled(w, DEPENDENCY_WAVES) for w in stored['windows']]
        foreign = [w for w in rows if not w['evidence'].startswith(reg.ITEM+'/') and not w['source']['path'].startswith(reg.ITEM+'/')]
        self.assertEqual(rows, reg.windows(ROOT)+foreign)
        registry = json.loads((ROOT/'research/byte-windows.json').read_text())
        self.assertIn(reg.SHARD, registry['shards'])
        for name in ('records.json', 'bodies.bin'):
            self.assertEqual(registry['evidence_sha256'].get(reg.ITEM+'/'+name),
                             hashlib.sha256((ITEM/name).read_bytes()).hexdigest(), name)
        if all(w is u for w, u in zip(stored['windows'], rows)):
            self.run_script('register.py')  # no row replaced: the shard text itself must still be current

    def test_disjoint_from_ops_and_ring_packets(self):
        mine = {r['start'] for r in json.loads((ITEM/'records.json').read_text())['records']}
        ops = {r['start'] for r in json.loads((OPS/'records.json').read_text())['records']}
        rings = {r['start'] for r in json.loads((RINGS/'records.json').read_text())['records']}
        self.assertEqual(mine, {0x4fdf070, 0x4fe0900, 0x4fde630, 0x4fcf190, 0x4fdfc90, 0x4fd5f00, 0x4fe18f0, 0x4fdce00, 0x4fe0e50, 0x4fe0150, 0x4fd3a20})
        self.assertFalse(mine & (ops | rings))

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-node115-p08-l1map-vec-try-folds/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['Cargo.lock', 'Cargo.toml', 'README.md', 'bodies.bin', 'offline.log', 'rebuild.py', 'records.json', 'register.py', 'rust-toolchain.toml', 'src/bin/l1map_copies_f64_row_folds.rs', 'src/bin/l1map_copies_nested_row.rs', 'src/bin/l1map_copies_nested_row_b12.rs', 'src/bin/l1map_copies_two_b12_row_folds.rs', 'src/bin/l1map_copies_vec_try_folds.rs', 'src/bin/l1map_copies_w6_pair_f64_row_folds.rs'])
        for line in (ITEM/'MANIFEST.sha256').read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((ITEM/name).read_bytes()).hexdigest(), digest, name)


if __name__ == '__main__':
    unittest.main()
