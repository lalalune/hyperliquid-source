import hashlib
import subprocess
import sys
from pathlib import Path
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]
PACKET_DIR = REPO_ROOT / 'research/work-items/RE-002-i3929-hyper-fork-patch-emulation'


class TestHyperForkPatchEmulation115(unittest.TestCase):
    def test_packet_manifest_matches_committed_files(self):
        manifest = PACKET_DIR / 'MANIFEST.sha256'
        self.assertTrue(manifest.is_file())
        rows = [
            line.strip().split('  ', 1)
            for line in manifest.read_text(encoding='utf-8').splitlines()
            if line.strip()
        ]
        self.assertEqual({name for _, name in rows}, {'README.md', 'emulate.py', 'offline.log', 'vectors.tsv'})
        for want, name in rows:
            target = PACKET_DIR / name
            self.assertTrue(target.is_file(), f'missing {name}')
            got = hashlib.sha256(target.read_bytes()).hexdigest()
            self.assertEqual(got, want, f'digest mismatch for {name}')

    def test_live_hyper_fork_patch_emulation_and_controls(self):
        proc = subprocess.run(
            [sys.executable, str(PACKET_DIR / 'emulate.py')],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn(
            'OK: 36 emulated #115 hyper-fork patch vectors match '
            '(24 on 0x2e7c100 ConnectingTcp::new + 12 on 0x15aeae0 ConnectingTcpRemote::connect); '
            '9/9 binary-mutation controls rejected',
            proc.stdout,
        )


if __name__ == '__main__':
    unittest.main()
