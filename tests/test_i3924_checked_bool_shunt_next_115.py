'''RE-017-i3924-checked-bool-shunt-next: committed body equals node 115 outside its relocation fields.'''
import hashlib
import importlib.util
import json
import os
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HERE = ROOT / 'research/work-items/RE-017-i3924-checked-bool-shunt-next'


class Packet(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-017-i3924-checked-bool-shunt-next/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'bodies.bin', 'offline.log', 'records.json', 'register.py'])
        for line in (HERE / 'MANIFEST.sha256').read_text().splitlines():
            digest, path = line.split('  ', 1)
            self.assertEqual(hashlib.sha256((HERE / path).read_bytes()).hexdigest(), digest, path)

    def test_registered(self):
        doc = json.loads((ROOT / 'research/byte-windows/dep-rust-core-02.json').read_text())
        w, = [w for w in doc['windows'] if w['id'] == 'node115-i3924-checked-bool-shunt-next-4fea5c0']
        self.assertEqual((w['start'], w['end'], w['component']), (0x4fea5c0, 0x4fea69c, 'action-wire'))

    def test_body(self):
        old = os.getcwd()
        os.chdir(ROOT)
        try:
            spec = importlib.util.spec_from_file_location('reg17', HERE / 'register.py')
            mod = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(mod)
            if not mod.replay.prior.NODE.exists():
                self.skipTest('node 115 unavailable')
            doc = json.loads((HERE / 'records.json').read_text())
            raw = (HERE / 'bodies.bin').read_bytes()
            mod.recheck(doc, raw)
            bad = bytearray(raw)
            bad[0] ^= 1
            with self.assertRaises(AssertionError):
                mod.recheck(doc, bytes(bad))
        finally:
            os.chdir(old)


if __name__ == '__main__':
    unittest.main()
