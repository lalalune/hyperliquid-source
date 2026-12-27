"""#3912 HIP-3 buffered writers. All input is offline."""
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tests'))
from replaced_rows import packet_rows

PACKET = ROOT / 'research/work-items/RE-010-i3912-hip3-sub-deployer-content-115'
SHARD = ROOT / 'research/byte-windows/re-010-i3912-hip3-sub-deployer-content-115.json'


class Hip3SubDeployerContent(unittest.TestCase):
    def test_node_operands_unwind_and_mutations(self):
        run = subprocess.run([sys.executable, '-B', str(PACKET / 'verify.py'), '--controls'],
                             text=True, capture_output=True, cwd=ROOT)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn('call 0x467d674 to 0x459ec70', run.stdout)
        self.assertIn('1955 vs 2003 bytes, unmatched', run.stdout)
        self.assertIn('1661 fixed bytes, CIE/FDE/LSDA equal', run.stdout)
        self.assertIn('9 corruptions rejected', run.stdout)

    def test_two_full_extents_only_one_alignment(self):
        registry = json.loads((ROOT / 'research/byte-windows.json').read_bytes())
        self.assertEqual(registry['shards'].count(SHARD.relative_to(ROOT).as_posix()), 1)
        for f in (SHARD, PACKET / 'body.bin', PACKET / 'rmp.bin', PACKET / 'record.json'):
            path = f.relative_to(ROOT).as_posix()
            self.assertEqual(registry['evidence_sha256'][path], sha256(f.read_bytes()).hexdigest())
        good, candidate = packet_rows(ROOT, json.loads(SHARD.read_bytes())['windows'], PACKET.name)
        for row, start, end, size in [(good, 0x459ec70, 0x459f3a1, 1841), (candidate, 0x45a09f0, 0x45a11c3, 1955)]:
            self.assertEqual((row['start'], row['end']), (start, end))
            self.assertEqual(row['dependency'], 'vendored-crates')
            self.assertEqual(row['component'], 'action-wire')
            self.assertEqual(row['source']['length'], size)
            self.assertEqual((ROOT / row['source']['path']).stat().st_size, size)
        self.assertEqual(good['relocations']['pointer'], ['records', 0, 'relocations'])
        self.assertEqual(candidate['comparison_mode'], 'extent-mismatch')
        self.assertNotIn('relocations', candidate)

    def test_compiled_call_targets(self):
        run = subprocess.run([sys.executable, '-B', str(PACKET / 'links.py')],
                             text=True, capture_output=True, cwd=ROOT)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertEqual(run.stdout, (PACKET / 'callees.log').read_text())
        self.assertIn('0x44a48f0 1134 971 41 35 ', run.stdout)
        self.assertIn('9 callee bodies compared, 9 changed instructions rejected', run.stdout)
