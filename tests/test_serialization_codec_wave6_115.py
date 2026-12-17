import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REBUILD = ROOT / 'research/work-items/RE-005-node115-serialization-codec-wave6/rebuild.py'


class SerializationCodecWave6Node115Tests(unittest.TestCase):
    def _run(self, flag: str) -> str:
        res = subprocess.run([sys.executable, str(REBUILD), flag], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, f'{flag} failed:\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}')
        return res.stdout

    def test_committed_bodies_match_target_fde_extents(self):
        out = self._run('--check')
        self.assertIn('CHECK OK: 3 windows, 2879 B relocation-qualified', out)

    def test_offline_rebuild_matches_committed_bodies(self):
        out = self._run('--rebuild')
        self.assertIn('REBUILD OK: 3 windows, 2879 B relocation-qualified', out)

    def test_negative_controls_and_corruption_rejected(self):
        out = self._run('--negatives')
        self.assertIn('NEGATIVE neg_gossip_rpc_response vs 0x5aac7c0:', out)
        self.assertIn('NEGATIVE neg_commit_proof vs 0x4fbb010:', out)
        self.assertIn('NEGATIVE neg_block_wire vs 0x4fb7760:', out)
        self.assertIn('NEGATIVE corrupted body rejected:', out)


if __name__ == '__main__':
    unittest.main()
