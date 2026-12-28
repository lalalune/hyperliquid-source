"""Regression: test_node_runtime_delay_schedule_snapshot_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_node_runtime_delay_schedule_snapshot_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'build.sh', 'experiments.py', 'model-delay-schedule.bin', 'model/Cargo.lock', 'model/Cargo.toml', 'model/base/Cargo.toml', 'model/base/src/lib.rs', 'model/logs/Cargo.toml', 'model/logs/src/lib.rs', 'model/node/Cargo.toml', 'model/node/src/connections.rs', 'model/node/src/main.rs', 'model/node/src/profiled_mutex.rs', 'model/sampler/Cargo.toml', 'model/sampler/src/lib.rs', 'offline.log', 'records.json', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
