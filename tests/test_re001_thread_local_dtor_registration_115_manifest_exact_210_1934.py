"""Regression: research/work-items/RE-001-thread-local-dtor-registration-115/verify.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-thread-local-dtor-registration-115/verify.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('assert sorted(line.split(None, 1)[1]', src)
        self.assertIn("['README.md', 'callers.tsv', 'census.py', 'excerpts/caller_0x5c908b0.txt', 'excerpts/caller_0x5c9b500.txt', 'excerpts/dtor_0x15b6ca0.txt', 'excerpts/dtor_0x15b6cc0.txt', 'excerpts/dtor_0x1619fe0.txt', 'excerpts/dtor_0x16293a0.txt', 'excerpts/dtor_0x16f0f10.txt', 'excerpts/dtor_0x26a0570.txt', 'excerpts/dtor_0x26a05d0.txt', 'excerpts/dtor_0x26a05f0.txt', 'excerpts/dtor_0x2e941a0.txt', 'excerpts/dtor_0x3f11060.txt', 'excerpts/dtor_0x3f110c0.txt', 'excerpts/dtor_0x4752f70.txt', 'excerpts/dtor_0x4752fe0.txt', 'excerpts/dtor_0x4780330.txt', 'excerpts/dtor_0x4e390e0.txt', 'excerpts/dtor_0x4e39140.txt', 'excerpts/dtor_0x4e39190.txt', 'excerpts/dtor_0x5bb5200.txt', 'excerpts/dtor_0x5bb9630.txt', 'excerpts/dtor_0x5bc1830.txt', 'excerpts/dtor_0x5c7f7d0.txt', 'excerpts/dtor_0x5c7f7f0.txt', 'excerpts/dtor_0x5ccc7e0.txt', 'excerpts/dtor_0x5cd8510.txt', 'excerpts/dtor_0x5cdf3e0.txt', 'excerpts/dtor_0x5cdf410.txt', 'excerpts/dtor_0x5cffca0.txt', 'excerpts/dtor_0x5d00840.txt', 'excerpts/dtor_runner.txt', 'excerpts/grow_one.txt', 'excerpts/guard_alloc.txt', 'excerpts/guard_free.txt', 'excerpts/guard_use.txt', 'excerpts/key_enable.txt', 'excerpts/register_dtor.txt', 'export_excerpts.py', 'frames.txt', 'gen_records.py', 'records.json', 'relocations.txt', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
