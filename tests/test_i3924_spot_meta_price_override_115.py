"""RE-023-i3924-spot-meta-price-override: committed rebuilt bodies equal node #115 outside their recorded relocation fields."""
import hashlib, importlib.util, json, os, unittest
from pathlib import Path

HERE = Path(__file__).resolve().parents[1] / 'research/work-items/RE-023-i3924-spot-meta-price-override'
SPEC = importlib.util.spec_from_file_location('verify', HERE / 'verify.py')
v = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(v)
try:
    import capstone
except ImportError:
    capstone = None


@unittest.skipUnless(capstone and v.NODE.exists(), 'capstone or node #115 unavailable')
class Packet(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.node = v.Elf(v.NODE)
        cls.fde = v.node_fdes(cls.node)
        cls.records = json.loads((HERE / 'records.json').read_text())['records']
        cls.bodies = (HERE / 'bodies.bin').read_bytes()

    def test_manifest(self):
        entries = []
        for line in (HERE / 'MANIFEST.sha256').read_text().splitlines():
            if not line.strip():
                continue
            digest, path = line.split('  ', 1)
            self.assertEqual(hashlib.sha256((HERE / path).read_bytes()).hexdigest(), digest, path)
            entries.append(path)
        # The exact entry list, so a dropped line replaced by a duplicate cannot pass.
        self.assertEqual(
            sorted(entries),
            sorted([
                'README.md',
                'bodies.bin',
                'crate/Cargo.lock',
                'crate/Cargo.toml',
                'crate/mt/Cargo.toml',
                'crate/mt/src/lib.rs',
                'crate/src/main.rs',
                'offline.log',
                'records.json',
                'spec.json',
                'verify.py',
            ]),
        )
        self.assertEqual(len(entries), 11)

    def test_committed_bodies(self):
        v.check(self.records, self.bodies, self.node, self.fde)

    def test_corruption_is_rejected(self):
        for r in self.records:
            fields = {x['offset'] + i for x in r['relocations'] for i in range(4)}
            at = next(i for i in range(r['end'] - r['start']) if i not in fields)
            bad = bytearray(self.bodies)
            bad[r['source_offset'] + at] ^= 1
            r = dict(r, source_body_sha256=hashlib.sha256(
                bad[r['source_offset']:r['source_offset'] + r['end'] - r['start']]).hexdigest())
            with self.assertRaises(SystemExit):
                v.check([r], bytes(bad), self.node, self.fde)

    @unittest.skipUnless(os.environ.get('HL_REBUILD'), 'set HL_REBUILD=1 to rebuild the crate with cargo')
    def test_rebuild(self):
        v.main(['--build'])


if __name__ == '__main__':
    unittest.main()
