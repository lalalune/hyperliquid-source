"""Offline checks of the compiled operands and the execution census of transport (#3911)."""
import csv
import hashlib
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
OPERANDS = ROOT / 'research/work-items/RE-012-i3911-transport-compiled-operands'
CENSUS = ROOT / 'research/work-items/RE-012-i3911-transport-execution-census'
NODE = ROOT / 'artifacts/node/115/hl-node'


def rows(path):
    with path.open() as f:
        return list(csv.DictReader(f, delimiter='\t'))


class CompiledOperands(unittest.TestCase):
    def test_manifests_cover_the_packets(self):
        for packet in (OPERANDS, CENSUS):
            listed = [line.split('  ', 1) for line in (packet / 'MANIFEST.sha256').read_text().splitlines()]
            for digest, name in listed:
                self.assertEqual(hashlib.sha256((packet / name).read_bytes()).hexdigest(), digest, name)
            files = {str(p.relative_to(packet)) for p in packet.rglob('*')
                     if p.is_file() and '__pycache__' not in p.parts}
            self.assertEqual({name for _, name in listed}, files - {'MANIFEST.sha256'})
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-i3911-transport-compiled-operands/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bind.py', 'bindings.py', 'bindings.tsv', 'harnesses.py', 'offline.log', 'open.tsv', 'verify.py'])
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-012-i3911-transport-execution-census/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'executed.tsv', 'functions.tsv', 'not_counted.tsv', 'offline.log', 'verify.py'])

    def test_an_open_field_has_no_proof(self):
        proven = {(r['function'], r['field']) for r in rows(OPERANDS / 'bindings.tsv') if r['proof']}
        left = {(r['function'], r['field']) for r in rows(OPERANDS / 'open.tsv')}
        self.assertEqual(len(left), 220)
        self.assertFalse(proven & left)

    @unittest.skipUnless(NODE.exists(), 'node #115 binary required')
    def test_the_operands_agree_with_the_binary_and_reject_controls(self):
        done = subprocess.run([sys.executable, '-B', OPERANDS / 'verify.py'], capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(done.stdout.count(': rejected'), 7)

    @unittest.skipUnless(NODE.exists(), 'node #115 binary required')
    def test_the_census_agrees_with_the_binary(self):
        done = subprocess.run([sys.executable, '-B', CENSUS / 'verify.py'], capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn('OK: 238 functions, 9901 of 33254 instructions', done.stdout)


if __name__ == '__main__':
    unittest.main()
