"""Regression: test_transport_callees_3911_115 must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).with_name('test_transport_callees_3911_115.py')
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn("self.assertEqual(sorted(line.split(None, 1)[1]", src)
        self.assertIn("['README.md', 'bodies.tsv', 'callees.py', 'callees.tsv', 'callers.tsv', 'comparison.json', 'compiled.json', 'contradictions.tsv', 'destinations.tsv', 'fixed.py', 'functions.tsv', 'minute-counter/Cargo.lock', 'minute-counter/Cargo.toml', 'minute-counter/env/Cargo.toml', 'minute-counter/src/counter.rs', 'minute-counter/src/main.rs', 'near.tsv', 'offline.log', 'pairs.tsv', 'placed.bin', 'rebuild/build.py', 'rebuild/compare.py', 'rebuild/cross/cargo', 'rebuild/cross/env.sh', 'rebuild/cross/fakear', 'rebuild/cross/fakecc', 'rebuild/cross/fakeld', 'rebuild/cross/linux.toml', 'rebuild/cross/nm', 'rebuild/cross/rustc', 'rebuild/cross/sed', 'rebuild/delay.py', 'rebuild/judge.py', 'rebuild/near.py', 'rebuild/tables.py', 'result-debug/Cargo.lock', 'result-debug/Cargo.toml', 'result-debug/src/main.rs']", src)
if __name__ == "__main__":
    unittest.main()
