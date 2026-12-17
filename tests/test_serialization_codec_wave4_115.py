import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REBUILD = ROOT / 'research/work-items/RE-005-node115-serialization-codec-wave4/rebuild.py'


class SerializationCodecWave4Node115Tests(unittest.TestCase):
    def _run(self, flag: str) -> str:
        res = subprocess.run([sys.executable, str(REBUILD), flag], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(res.returncode, 0, f'{flag} failed:\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}')
        return res.stdout

    def test_committed_bodies_match_target_fde_extents(self):
        out = self._run('--check')
        self.assertIn('CHECK OK: 3 windows, 1955 B relocation-qualified', out)

    def test_offline_rebuild_matches_committed_bodies(self):
        out = self._run('--rebuild')
        self.assertIn('REBUILD OK: 3 windows, 1955 B relocation-qualified', out)

    def test_negative_controls_and_corruption_rejected(self):
        out = self._run('--negatives')
        self.assertIn('NEGATIVE neg_peer_entry vs 0x26e5710:', out)
        self.assertIn('NEGATIVE neg_enum_two_arcs vs 0x4fb5ce0:', out)
        self.assertIn('NEGATIVE neg_mainbox_etv vs 0x5822c50:', out)
        self.assertIn('NEGATIVE corrupted body rejected:', out)


if __name__ == '__main__':
    unittest.main()
