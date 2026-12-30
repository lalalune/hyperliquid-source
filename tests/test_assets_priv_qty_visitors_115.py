"""Replay and negative controls for RE-004-node115-priv-qty-visitors."""
import hashlib
import importlib.util
import json
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-004-node115-priv-qty-visitors'


def checker():
    path = ROOT / 'research/work-items/RE-008-alt-state-decoders/census.py'
    spec = importlib.util.spec_from_file_location('census_priv_qty', path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    mod.HERE = PACKET
    return mod


class PrivQtyVisitors(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = checker()
        cls.doc = cls.mod.verify()      # bytes, extents, digests and one flipped byte per window

    def test_totals(self):
        self.assertEqual((self.doc['windows_total'], self.doc['bytes_total']), (46, 12842))

    def test_each_target_vtable_spells_the_type(self):
        target = self.mod.Target()
        for w in self.doc['windows']:
            name = next(t for t in ('BigNtlPriv', 'NtliPriv', 'SziPriv', 'WeiPriv', 'NtlPriv', 'SzPriv', 'PxPriv')
                        if '::' + t + ' as ' in w['symbol'])
            texts = []
            for r in w['relocations']:
                field = int.from_bytes(target.read(w['start'] + r['offset'], 4), 'little', signed=True)
                texts += self.mod.expecting(target, w['start'] + r['offset'] + 4 + field)
            self.assertTrue(any(b' for ' + name.encode() + bytes(1) in x for x in texts), hex(w['start']))

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-004-node115-priv-qty-visitors/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'callees.py', 'census.json', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/b/Cargo.toml', 'harness/b/src/main.rs', 'harness/l/Cargo.toml', 'harness/l/src/lib.rs', 'offline.log', 'plan.json'])
        for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines():
            digest, rel = line.split('  ', 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), digest, rel)

    def test_each_extent_is_credited_once(self):
        index = json.loads((ROOT / 'research/byte-windows.json').read_text())
        rows = index['windows'] + [w for s in index['shards'] for w in json.loads((ROOT / s).read_text())['windows']]
        own = 0
        for w in self.doc['windows']:
            found = [r for r in rows if r['start'] < w['end'] and w['start'] < r['end']]
            self.assertEqual([(r['start'], r['end']) for r in found], [(w['start'], w['end'])])
            own += found[0]['id'] == f"node115-re004-privqty-{w['start']:x}"
        self.assertEqual(own, 6)


if __name__ == '__main__':
    unittest.main()
