"""Regression: test_agy_storage_point_spawn_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_agy_storage_point_spawn_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.bin', 'build.sh', 'harness/Cargo.lock', 'harness/Cargo.toml', 'harness/driver.rs', 'harness/replay.rs', 'harness/src/lib.rs', 'harness/vendor/errno-0.3.15/Cargo.toml', 'harness/vendor/errno-0.3.15/LICENSE-APACHE', 'harness/vendor/errno-0.3.15/LICENSE-MIT', 'harness/vendor/errno-0.3.15/src/hermit.rs', 'harness/vendor/errno-0.3.15/src/lib.rs', 'harness/vendor/errno-0.3.15/src/sys.rs', 'harness/vendor/errno-0.3.15/src/unix.rs', 'harness/vendor/errno-0.3.15/src/wasi.rs', 'harness/vendor/errno-0.3.15/src/windows.rs', 'harness/vendor/signal-hook-registry-1.4.9/Cargo.toml', 'harness/vendor/signal-hook-registry-1.4.9/LICENSE-APACHE', 'harness/vendor/signal-hook-registry-1.4.9/LICENSE-MIT', 'harness/vendor/signal-hook-registry-1.4.9/src/half_lock.rs', 'harness/vendor/signal-hook-registry-1.4.9/src/lib.rs', 'harness/vendor/signal-hook-registry-1.4.9/src/vec_map.rs', 'harness/vendor/windows-sys-0.61.2/Cargo.toml', 'harness/vendor/windows-sys-0.61.2/src/lib.rs', 'harness/worker.rs', 'records.json', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
