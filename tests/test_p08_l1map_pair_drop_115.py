"""Check the rebuilt destructor of an L1Map row holding two L1Maps against node 115 and the registry shard."""
import hashlib
import importlib.util
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ITEM = ROOT/'research/work-items/RE-001-node115-p08-l1map-pair-drop'
OPS = ROOT/'research/work-items/RE-001-node115-alt-l1map-ops'
sys.path.insert(0, str(Path(__file__).resolve().parent))  # tests/, for replaced_rows
from replaced_rows import DEPENDENCY_WAVES, unfilled  # noqa: E402


class L1MapPairDrop(unittest.TestCase):
    def run_script(self, name):
        out = subprocess.run([sys.executable, '-B', str(ITEM/name)], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stderr[-2000:])
        return out.stdout

    def test_stored_bodies_still_equal_the_node(self):
        totals = json.loads(self.run_script('rebuild.py').strip().splitlines()[-1])
        self.assertEqual((totals['windows'], totals['bytes'], totals['relocation_fields']), (1, 362, 7))

    def test_shard_matches_records(self):
        # register.py (check mode) compares the shard text with the rows it writes. A dependency
        # relocation fill (RE-002-i11390-rust-*-relocations-waveN) later replaced those rows and kept
        # each whole as prior_candidate, so make register.py's checks here on the rows as it wrote them.
        spec = importlib.util.spec_from_file_location('p08_l1map_pair_drop_register', ITEM/'register.py')
        register = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(register)
        shard = json.loads((ROOT/register.SHARD).read_text())
        self.assertEqual({**shard, 'windows': [unfilled(w, DEPENDENCY_WAVES) for w in shard['windows']]},
                         {'schema_version': 1, 'windows': register.windows(ROOT)})
        reg = json.loads((ROOT/'research/byte-windows.json').read_text())
        self.assertIn(register.SHARD, reg['shards'])
        for name in ('records.json', 'bodies.bin'):
            self.assertEqual(reg['evidence_sha256'].get(register.ITEM+'/'+name),
                             hashlib.sha256((ITEM/name).read_bytes()).hexdigest(), name)

    def test_disjoint_from_ops_packet(self):
        mine = {r['start'] for r in json.loads((ITEM/'records.json').read_text())['records']}
        ops = {r['start'] for r in json.loads((OPS/'records.json').read_text())['records']}
        self.assertEqual(mine, {0x5946e00})
        self.assertFalse(mine & ops)

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-node115-p08-l1map-pair-drop/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['Cargo.lock', 'Cargo.toml', 'README.md', 'bodies.bin', 'offline.log', 'rebuild.py', 'records.json', 'register.py', 'rust-toolchain.toml', 'src/bin/l1map_operations_p08pair.rs'])
        for line in (ITEM/'MANIFEST.sha256').read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((ITEM/name).read_bytes()).hexdigest(), digest, name)


if __name__ == '__main__':
    unittest.main()
