"""Check the rebuilt unstable-sort entry (ipnsort) of 0xb8-byte rows against node 115 and the registry shard."""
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
ITEM = ROOT/'research/work-items/RE-002-node115-p08-ipnsort-b8'


class IpnsortB8(unittest.TestCase):
    def run_script(self, name):
        out = subprocess.run([sys.executable, '-B', str(ITEM/name)], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(out.returncode, 0, out.stderr[-2000:])
        return out.stdout

    def test_stored_body_still_equals_the_node(self):
        totals = json.loads(self.run_script('rebuild.py').strip().splitlines()[-1])
        self.assertEqual((totals['windows'], totals['bytes']), (1, 853))

    def test_shard_matches_records(self):
        spec = importlib.util.spec_from_file_location('p08_ipnsort_b8_register', ITEM/'register.py')
        register = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(register)
        shard = json.loads((ROOT/register.SHARD).read_text())
        # Each shard row as this packet registered it; a rust-core relocation wave may have filled its fields since.
        rows = [unfilled(w, DEPENDENCY_WAVES) for w in shard['windows']]
        if rows == shard['windows']:
            # Nothing filled: register.py's own check compares the shard text and the pinned digests.
            self.run_script('register.py')
            return
        # register.py would list a filled row as foreign and write this packet's row beside it, so check what it checks
        # on the rows it registered: its windows first, then the rows other packets keep, and its pinned digests.
        mine = register.windows(ROOT)
        self.assertEqual(shard['schema_version'], 1)
        self.assertEqual(rows[:len(mine)], mine)
        prefix = register.ITEM+'/'
        for w in rows[len(mine):]:
            self.assertFalse(w['evidence'].startswith(prefix) or w['source']['path'].startswith(prefix), w['id'])
        reg = json.loads((ROOT/'research/byte-windows.json').read_text())
        self.assertIn(register.SHARD, reg['shards'])
        for name in ('records.json', 'bodies.bin'):
            self.assertEqual(reg['evidence_sha256'].get(register.ITEM+'/'+name),
                             hashlib.sha256((ITEM/name).read_bytes()).hexdigest(), name)

    def test_operands(self):
        record = json.loads((ITEM/'records.json').read_text())['records'][0]
        self.assertEqual((record['start'], record['end']), (0x5bd0a80, 0x5bd0dd5))
        self.assertEqual([o.get('destination') or o.get('imported') for o in record['operands']],
                         ['memcmp', 'memcmp', '0x5bd1040', 'memcmp'])

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-node115-p08-ipnsort-b8/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['Cargo.lock', 'Cargo.toml', 'README.md', 'bodies.bin', 'controls.py', 'offline.log', 'rebuild.py', 'records.json', 'register.py', 'rust-toolchain.toml', 'src/bin/ipnsort_b8.rs'])
        for line in (ITEM/'MANIFEST.sha256').read_text().splitlines():
            digest, name = line.split(None, 1)
            self.assertEqual(hashlib.sha256((ITEM/name).read_bytes()).hexdigest(), digest, name)


if __name__ == '__main__':
    unittest.main()
