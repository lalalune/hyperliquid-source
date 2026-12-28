"""Node #115 HTTP field construction by the sendRawTransaction forwarder."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
D = ROOT / 'research/work-items/RE-011-i3922-forward-request-header'


class ForwardHeader115(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-011-i3922-forward-request-header/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'behavior.log', 'behavior.rs', 'build.sh', 'check-behavior.sh', 'compiler.json', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/lib.rs', 'harness/src/main.rs', 'object.bin', 'offline.log', 'records.json', 'verify.py'])
        entries = (D / 'MANIFEST.sha256').read_text().splitlines()
        self.assertGreaterEqual(len(entries), 12)
        for line in entries:
            digest, name = line.split('  ', 1)
            self.assertEqual(hashlib.sha256((D / name).read_bytes()).hexdigest(), digest, name)

    def test_target_and_corruptions(self):
        proc = subprocess.run([sys.executable, '-B', str(D / 'verify.py'), '--self-test'],
                              cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn('2344 bytes, 2209 raw, 2208 equal outside 34 fields', proc.stdout)
        self.assertIn('27 LSDA sites, 172 LSDA bytes equal', proc.stdout)
        self.assertEqual(proc.stdout.count('rejected '), 7)

    def test_call_sites_and_tables(self):
        r, = json.loads((D / 'records.json').read_bytes())['records']
        self.assertEqual((r['start'], r['end'], r['source_offset']), (0x1750060, 0x1750988, 0))
        self.assertEqual([c['pc'] for c in r['callers']['calls'] if c['destination'] == r['start']],
                         [0x17497a5, 0x17498aa])
        self.assertEqual([c['text'] for c in r['callers']['literals']],
                         ['Content-Type', 'application/json', 'content-type', 'application/json'])
        tables = [b['table'] for b in r['bindings'] if 'table' in b]
        self.assertEqual([len(t) for t in tables], [5, 5, 5])
        self.assertEqual([t[0]['role'] for t in tables],
                         ['static_clone', 'promotable_even_clone', 'promotable_odd_clone'])
        self.assertEqual(tables[1][3]['address'], tables[2][3]['address'])
        self.assertNotEqual(tables[1][0]['address'], tables[2][0]['address'])
        self.assertEqual(r['comparison']['non_relocation_difference_offsets'], [])
        self.assertEqual(r['comparison']['relocation_bytes'], 136)

    def test_compiler_and_controls(self):
        saved = json.loads((D / 'compiler.json').read_bytes())
        self.assertEqual(saved['control']['size'], 2345)
        self.assertIn('7Builder6headerRe', saved['symbol'])
        self.assertIn('two identical links ' + saved['link_sha256'], (D / 'offline.log').read_text())
        self.assertIn('2 passed', (D / 'behavior.log').read_text())
        self.assertEqual((D / 'object.bin').read_bytes(), bytes.fromhex(saved['source_hex']))


if __name__ == '__main__':
    unittest.main()
