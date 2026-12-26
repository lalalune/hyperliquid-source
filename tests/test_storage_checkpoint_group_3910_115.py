"""RE-009-i3910-storage-checkpoint-group: recorded references of one linked build, read back from node #115."""
import hashlib
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-009-i3910-storage-checkpoint-group'


class StorageCheckpointGroup(unittest.TestCase):
    def test_manifest(self):
        rows = [line.split('  ', 1) for line in (PACKET / 'MANIFEST.sha256').read_text().splitlines()]
        self.assertEqual({name for _, name in rows}, {'README.md', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/app/Cargo.toml', 'harness/app/src/main.rs', 'harness/base/Cargo.toml', 'harness/base/src/build_mode.rs', 'harness/base/src/clock.rs', 'harness/base/src/fu.rs', 'harness/base/src/lib.rs', 'harness/base/src/limited.rs', 'harness/base/src/shell.rs', 'harness/base/src/singleton_set.rs', 'harness/base/src/sleep_retry.rs', 'harness/base/src/static_config.rs', 'harness/base/src/u.rs', 'harness/base/src/word.rs', 'harness/core/Cargo.toml', 'harness/core/src/lib.rs', 'harness/db/Cargo.toml', 'harness/db/src/db_home.rs', 'harness/db/src/db_hub.rs', 'harness/db/src/evm_db.rs', 'harness/db/src/lib.rs', 'harness/db/src/owned_db_home.rs', 'harness/db/src/rocks_db.rs', 'harness/evm/Cargo.toml', 'harness/evm/src/lib.rs', 'harness/evm/src/maintenance.rs', 'harness/evm_hub/Cargo.toml', 'harness/evm_hub/src/lib.rs', 'harness/evm_pre/Cargo.toml', 'harness/evm_pre/src/lib.rs', 'harness/gossip/Cargo.toml', 'harness/gossip/src/lib.rs', 'harness/rocks-sys/Cargo.toml', 'harness/rocks-sys/src/lib.rs', 'offline.log', 'records.json', 'verify.py'})
        for digest, name in rows:
            self.assertEqual(hashlib.sha256((PACKET / name).read_bytes()).hexdigest(), digest, name)

    @unittest.skipUnless((ROOT / 'artifacts/node/115/hl-node').is_file(), 'node #115 binary required')
    def test_references(self):
        run = subprocess.run([sys.executable, '-B', PACKET / 'verify.py'], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn('every reference equal in 21 windows, 8442 B (3 damaged records refused)', run.stdout)


if __name__ == '__main__':
    unittest.main()
