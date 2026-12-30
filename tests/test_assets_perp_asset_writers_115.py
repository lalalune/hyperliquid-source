"""Replay and negative controls for RE-004-node115-perp-asset-writers."""
import hashlib
import importlib.util
import struct
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-004-node115-perp-asset-writers'


def checker():
    spec = importlib.util.spec_from_file_location('perp_asset_writers', PACKET / 'writers.py')
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.C


class PerpAssetWriters(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mod = checker()
        cls.mod.HERE = PACKET
        cls.doc = cls.mod.verify()      # bytes, extents, digests and one flipped byte per window
        cls.target = cls.mod.Target()

    def test_totals(self):
        self.assertEqual((self.doc['windows_total'], self.doc['bytes_total'], self.doc['raw_equal_bytes']), (5, 4533, 4246))

    def rel(self, at, size):
        return at + size + struct.unpack('<i', self.target.read(at + size - 4, 4))[0]

    def test_margin_mode_writer_is_called(self):
        for start in (0x2d3b390, 0x44a5a70, 0x537fc50):
            code = self.target.read(start, 813)
            calls = [self.rel(start + i, 5) for i in range(len(code) - 5) if code[i] == 0xe8]
            self.assertIn(calls[4] if len(calls) > 4 else None, (0x2924dc0, 0x3c41210, 0x5a27570), hex(start))

    def test_perp_meta_map_stride_is_72(self):
        body = (PACKET / 'bodies.bin').read_bytes()
        for w in self.doc['windows']:
            if w['end'] - w['start'] != 1047:
                continue
            for code in (self.target.read(w['start'], 1047), body[w['offset']:w['offset'] + 1047]):
                self.assertEqual(code[0x200:0x208].hex(), '488d0cc9488d3cca', hex(w['start']))

    def test_each_window_is_credited_once(self):
        rows = self.mod.byte_progress.load_registry(ROOT)['windows']
        for w in self.doc['windows']:
            found = [r['id'] for r in rows if r['start'] < w['end'] and w['start'] < r['end']]
            self.assertEqual(found, [f"node115-re004-perpasset-{w['start']:x}"])

    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-004-node115-perp-asset-writers/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'census.json', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/b/Cargo.toml', 'harness/b/src/main.rs', 'harness/l/Cargo.toml', 'harness/l/src/lib.rs', 'harness/m/Cargo.toml', 'harness/m/src/lib.rs', 'harness/u/Cargo.toml', 'harness/u/src/lib.rs', 'offline.log', 'plan.json', 'writers.py'])
        for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines():
            digest, rel = line.split('  ', 1)
            self.assertEqual(hashlib.sha256((PACKET / rel).read_bytes()).hexdigest(), digest, rel)


if __name__ == '__main__':
    unittest.main()
