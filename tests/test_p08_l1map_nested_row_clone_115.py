"""Check the rebuilt row-clone closures of a VecDeque copy with nested L1Map rows against node 115 and the registry shard."""
import hashlib
import importlib.util
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(Path(__file__).resolve().parent))  # tests/, for replaced_rows
from replaced_rows import DEPENDENCY_WAVES, unfilled  # noqa: E402
ITEM = ROOT/'research/work-items/RE-001-node115-p08-l1map-nested-row-clone'
RINGS = ROOT/'research/work-items/RE-001-node115-p08-l1map-ring-folds'
OPS = ROOT/'research/work-items/RE-001-node115-alt-l1map-ops'


class L1MapNestedRowClone(unittest.TestCase):
    def run_script(self, name):
        out = subprocess.run([sys.executable, '-B', str(ITEM/name)], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stderr[-2000:])
        return out.stdout

    def test_stored_bodies_still_equal_the_node(self):
        totals = json.loads(self.run_script('rebuild.py').strip().splitlines()[-1])
        self.assertEqual((totals['windows'], totals['bytes']), (3, 766))

    def test_shard_matches_records(self):
        # register.py (check mode) compares the shard text with the rows it writes. A rust-core
        # relocation fill wave replaces those rows and keeps each whole as prior_candidate, so the
        # same check runs here on the rows as this packet registered them.
        spec = importlib.util.spec_from_file_location('p08_nested_row_register', ITEM/'register.py')
        register = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(register)
        mine = register.windows(ROOT)
        self.assertEqual(len(mine), 3)
        shard = [unfilled(w, DEPENDENCY_WAVES) for w in json.loads((ROOT/register.SHARD).read_text())['windows']]
        self.assertEqual(shard[:len(mine)], mine)
        for w in shard[len(mine):]:
            self.assertFalse(w['evidence'].startswith(register.ITEM+'/') or w['source']['path'].startswith(register.ITEM+'/'))
        reg = json.loads((ROOT/'research/byte-windows.json').read_text())
        self.assertIn(register.SHARD, reg['shards'])
        for name in ('records.json', 'bodies.bin'):
            self.assertEqual(reg['evidence_sha256'].get(register.ITEM+'/'+name),
                             hashlib.sha256((ITEM/name).read_bytes()).hexdigest(), name)

    def test_disjoint_from_ops_and_ring_packets(self):
        mine = {r['start'] for r in json.loads((ITEM/'records.json').read_text())['records']}
        ops = {r['start'] for r in json.loads((OPS/'records.json').read_text())['records']}
        rings = {r['start'] for r in json.loads((RINGS/'records.json').read_text())['records']}
        self.assertEqual(mine, {0x561c3e0, 0x561e560, 0x561f000})
        self.assertFalse(mine & (ops | rings))

    def test_manifest(self):
        entries = []
        for line in (ITEM/'MANIFEST.sha256').read_text().splitlines():
            if not line.strip():
                continue
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((ITEM/name).read_bytes()).hexdigest(), digest, name)
            entries.append(name)
        # The exact entry list, so a dropped line replaced by a duplicate cannot pass.
        self.assertEqual(
            sorted(entries),
            sorted([
                'Cargo.lock',
                'Cargo.toml',
                'README.md',
                'bodies.bin',
                'offline.log',
                'rebuild.py',
                'records.json',
                'register.py',
                'rust-toolchain.toml',
                'src/bin/l1map_copies_nested_row.rs',
                'src/bin/l1map_copies_nested_row_b12.rs',
            ]),
        )
        self.assertEqual(len(entries), 11)


if __name__ == '__main__':
    unittest.main()
