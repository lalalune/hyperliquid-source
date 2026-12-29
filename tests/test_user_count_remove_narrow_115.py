"""Per-user count decrement 0x23f6680 / 0x23f6a30 narrowing packet in node 115 (issue 3915; partial, no window)."""
import hashlib
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-006-node115-user-count-remove-narrow'
BIN = ROOT / 'artifacts/node/115/hl-node'


class UserCountRemoveNarrow(unittest.TestCase):
    def test_manifest(self):
        import pathlib
        self.assertEqual(sorted(line.split(None, 1)[1].strip().lstrip("*") for line in (pathlib.Path(__file__).resolve().parents[1] / 'research/work-items/RE-006-node115-user-count-remove-narrow/MANIFEST.sha256').read_text(encoding="utf-8").split("\n") if line.strip()), ['README.md', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/src/l1_map.rs', 'harness/src/lib.rs', 'narrow.py', 'offline.log'])
        for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines():
            want, name = line.split('  ', 1)
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), want, name)

    def test_log_states_partial_result(self):
        log = (PACKET / 'offline.log').read_text()
        self.assertIn('model for 0x23f6680 939 bytes 226 instructions; target 939 bytes 230', log)
        self.assertIn('normalized differing lines 92', log)
        self.assertIn('model for 0x23f6a30 958 bytes 231 instructions; target 974 bytes 235', log)
        self.assertIn('normalized differing lines 110', log)

    def test_readme_does_not_claim_a_match(self):
        text = (PACKET / 'README.md').read_text()
        self.assertIn('Not matched, not registered.', text)
        self.assertIn('partial, narrows', text)

    @unittest.skipUnless(BIN.exists(), 'node 115 binary not present')
    def test_target_facts(self):
        run = subprocess.run([sys.executable, '-B', str(PACKET / 'narrow.py')], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn('target 0x23f6680 0x23f6a2b 939 bytes 230 instructions 13 calls', run.stdout)
        self.assertIn('target 0x23f6a30 0x23f6dfe 974 bytes 235 instructions 13 calls', run.stdout)


if __name__ == '__main__':
    unittest.main()
