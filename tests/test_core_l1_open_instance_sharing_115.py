import subprocess
import sys
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
PACKET_DIR = REPO / 'research' / 'work-items' / 'RE-009-node115-core-l1-open-instance-sharing'
BIN = REPO / 'artifacts' / 'node' / '115' / 'hl-node'


class TestCoreL1OpenInstanceSharing115(unittest.TestCase):
    def test_manifest_sha256(self) -> None:
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*").removeprefix("./") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-009-node115-core-l1-open-instance-sharing/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip() and not line.strip().startswith("#")), ['README.md', 'model/async_probe.rs', 'model/lib.rs', 'offline.log', 'probe.py', 'verify.py'])
        res = subprocess.run(['sha256sum', '-c', 'MANIFEST.sha256'], cwd=PACKET_DIR,
                             capture_output=True, text=True, check=False)
        self.assertEqual(res.returncode, 0, msg=res.stdout + res.stderr)

    @unittest.skipUnless(BIN.exists(), 'captured binary not present')
    def test_verify_static(self) -> None:
        res = subprocess.run([sys.executable, str(PACKET_DIR / 'verify.py')], cwd=REPO,
                             capture_output=True, text=True, check=False)
        self.assertEqual(res.returncode, 0, msg=res.stdout + res.stderr)
        self.assertIn('STATIC PASS', res.stdout)
        self.assertIn('0x5828160 (caller 0x5a65489)', res.stdout)
        self.assertIn('ASYNC CALLER PASS', res.stdout)
        self.assertIn('node/src/gossip_config.rs:285:35', res.stdout)


if __name__ == '__main__':
    unittest.main()
