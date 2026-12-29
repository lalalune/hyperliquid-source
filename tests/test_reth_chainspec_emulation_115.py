import hashlib
import subprocess
import sys
from pathlib import Path
import unittest

REPO_ROOT = Path(__file__).resolve().parents[1]
PACKET_DIR = REPO_ROOT / 'research/work-items/RE-002-i3929-reth-chainspec-emulation'


class TestRethChainspecEmulation115(unittest.TestCase):
    def test_packet_manifest_matches_committed_files(self):
        manifest = PACKET_DIR / 'MANIFEST.sha256'
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-002-i3929-reth-chainspec-emulation/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'emulate.py', 'offline.log', 'vectors.tsv'])
        self.assertTrue(manifest.is_file())
        rows = [
            line.strip().split('  ', 1)
            for line in manifest.read_text(encoding='utf-8').splitlines()
            if line.strip()
        ]
        self.assertGreaterEqual(len(rows), 4)
        for want, name in rows:
            target = PACKET_DIR / name
            self.assertTrue(target.is_file(), f'missing {name}')
            got = hashlib.sha256(target.read_bytes()).hexdigest()
            self.assertEqual(got, want, f'digest mismatch for {name}')

    def test_live_reth_chainspec_emulation_and_controls(self):
        proc = subprocess.run(
            [sys.executable, str(PACKET_DIR / 'emulate.py')],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        self.assertIn(
            'OK: 18 emulated #115 reth-chainspec ChainSpecBuilder::build (0x5bccf90) vectors match; '
            '6/6 binary-mutation controls rejected',
            proc.stdout,
        )


if __name__ == '__main__':
    unittest.main()
