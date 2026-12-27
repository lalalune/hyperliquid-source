"""RE-008 #3928: the table and the code locations of the staking work at the end of a block (`0x3c3f780`)."""
import csv
import hashlib
import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-008-i3928-staking-end-block-emulation'
NODE = ROOT / 'artifacts/node/115/hl-node'


def rows():
    with open(PACKET / 'vectors.tsv', newline='') as f:
        return list(csv.DictReader(f, delimiter='\t'))


class EndBlock(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-008-i3928-staking-end-block-emulation/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'emulate.py', 'mutants.sh', 'offline.log', 'vectors.tsv'])
        for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines():
            digest, name = line.split(maxsplit=1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    def test_blocks_call_the_steps_in_one_order(self):
        order = ['stage', 'distribute', 'jailed history', 'history row', 'epoch lookup', 'expired signers', 'decay']
        blocks = [row for row in rows() if row['step'] != 'init']
        self.assertEqual(len(blocks), 107)
        for row in blocks:
            calls = [call.split(':')[0] for call in row['calls'].split(';')[0].split(',')]
            self.assertEqual(calls, [step for step in order if step in calls], (row['case'], row['step']))
            self.assertLessEqual({'stage', 'distribute', 'jailed history', 'epoch lookup', 'decay'}, set(calls))

    def test_the_bytes_of_the_target_give_the_table(self):
        with open(NODE, 'rb') as f:
            if f.read(4) != b'\x7fELF':
                self.skipTest('node #115 is a Git LFS pointer here')
        spec = importlib.util.spec_from_file_location('staking_end_block', PACKET / 'emulate.py')
        emulate = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(emulate)
        image = emulate.load_image()
        emulate.check_static(image)
        self.assertEqual(emulate.derive(image), (PACKET / 'vectors.tsv').read_text())


if __name__ == '__main__':
    unittest.main()
