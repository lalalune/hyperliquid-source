"""Offline checks of the callees of the counted transport functions (#3911)."""
import csv
import hashlib
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-012-i3911-transport-callees'
NODE = ROOT / 'artifacts/node/115/hl-node'


def rows(name):
    with (PACKET / name).open() as f:
        return list(csv.DictReader(f, delimiter='\t', quoting=csv.QUOTE_NONE))


class TransportCallees(unittest.TestCase):
    def run_script(self, name, *args):
        done = subprocess.run([sys.executable, '-B', PACKET / name, *args], capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stderr)
        return done.stdout

    def test_manifest_covers_the_packet(self):
        listed = [line.split('  ', 1) for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines()]
        for digest, name in listed:
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)
        files = {str(p.relative_to(PACKET)) for p in sorted(PACKET.rglob('*')) if p.is_file() and '__pycache__' not in p.parts}
        self.assertEqual({name for _, name in listed}, files - {'MANIFEST.sha256'})

    def test_every_operand_has_one_class(self):
        table = rows('callees.tsv')
        self.assertEqual(sum('[' not in r['field'] for r in table), 3066)
        self.assertEqual(len({(r['function'], r['field']) for r in table}), len(table))
        self.assertTrue(all(r['class'] for r in table))

    @unittest.skipUnless(NODE.exists(), 'node #115 binary required')
    def test_the_table_agrees_with_the_binary(self):
        self.assertIn('  3066 operands\n', self.run_script('callees.py', '--check'))

    @unittest.skipUnless(NODE.exists(), 'node #115 binary required')
    def test_corrupted_tables_are_rejected(self):
        self.assertEqual(self.run_script('callees.py', '--self-test').count(': rejected'), 15)

    @unittest.skipUnless(NODE.exists(), 'node #115 binary required')
    def test_the_corrected_bodies(self):
        self.assertEqual(self.run_script('fixed.py', '--check').count('unwind record'), 3)
        self.assertIn('a callee with another body', self.run_script('fixed.py', '--self-test'))


if __name__ == '__main__':
    unittest.main()
