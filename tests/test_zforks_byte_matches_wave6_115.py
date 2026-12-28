import hashlib
import platform
import subprocess
import sys
from pathlib import Path
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]
PACKET_DIR = REPO_ROOT / 'research/work-items/RE-002-i3929-zforks-byte-matches-wave6'


class TestZforksByteMatchesWave6115(unittest.TestCase):
    def test_packet_manifest_matches_committed_files(self):
        manifest = PACKET_DIR / 'MANIFEST.sha256'
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-i3929-zforks-byte-matches-wave6/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'bodies.bin', 'ef_core.rs', 'ef_main.rs', 'offline.log', 'records.json', 'verify.py'])
        self.assertTrue(manifest.is_file())
        rows = [
            line.strip().split('  ', 1)
            for line in manifest.read_text(encoding='utf-8').splitlines()
            if line.strip()
        ]
        self.assertGreaterEqual(len(rows), 7)
        for want, name in rows:
            target = PACKET_DIR / name
            self.assertTrue(target.is_file(), f'missing {name}')
            got = hashlib.sha256(target.read_bytes()).hexdigest()
            self.assertEqual(got, want, f'digest mismatch for {name}')

    def test_static_verify_and_controls(self):
        proc = subprocess.run(
            [sys.executable, str(PACKET_DIR / 'verify.py'), '--static'],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn('STATIC OK: 2/2 FDEs, 1464 B (1388/1388 non-reloc equal)', proc.stdout)

    def test_live_deterministic_rebuild_on_linux_x86_64(self):
        if sys.platform != 'linux' or platform.machine() not in ('x86_64', 'AMD64'):
            self.skipTest('live rustc x86_64-unknown-linux-gnu ThinLTO rebuild verified on Linux x86-64')
        proc = subprocess.run(
            [sys.executable, str(PACKET_DIR / 'verify.py')],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn('ALL CHECKS PASSED: 2/2 FDEs (1464 B, 1388/1388 non-reloc equal)', proc.stdout)


if __name__ == '__main__':
    unittest.main()
