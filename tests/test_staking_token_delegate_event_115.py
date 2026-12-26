"""Evidence check for RE-008-node115-token-delegate-record (staking, 0x55f4020)."""
import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-008-node115-token-delegate-record'
sys.path.insert(0, str(ROOT / 'tools'))
import byte_progress  # noqa: E402


class Packet(unittest.TestCase):
    def test_committed_body(self):
        run = subprocess.run([sys.executable, '-B', str(PACKET.relative_to(ROOT) / 'verify.py'), '--check'],
                             cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn('PASS committed body token_delegate_event 0x55f4020 893 B, raw-equal 867 non-relocation diffs 0, 8 destinations bound', run.stdout)

    def test_manifest(self):
        self.assertEqual({line.split(None, 1)[1].strip().lstrip('*') for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines() if line.strip()}, {'README.md', 'bodies.bin', 'delegate.rs', 'offline.log', 'records.json', 'verify.py'})
        run = subprocess.run(['sha256sum', '-c', 'MANIFEST.sha256'], cwd=PACKET, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)

    def test_log_records_controls(self):
        log = (PACKET / 'offline.log').read_text()
        self.assertIn('token_delegate_event 893 B, target 893 B, raw-equal 867 relocation fields 8 non-relocation diffs 0', log)
        self.assertIn('control (branch folding left on (no -disable-branch-fold)): 891 B', log)
        self.assertIn('control (flag written as a plain comparison): 891 B', log)

    def test_registered_once(self):
        windows = [w for w in byte_progress.load_registry(ROOT)['windows'] if w['target'] == 'node115']
        for rec in json.loads((PACKET / 'records.json').read_text())['records']:
            hits = [w for w in windows if w['start'] < rec['end'] and w['end'] > rec['start']]
            self.assertEqual([(w['id'], w['start'], w['end'], w['component']) for w in hits],
                             [(rec['id'], rec['start'], rec['end'], 'staking')])


if __name__ == '__main__':
    unittest.main()
