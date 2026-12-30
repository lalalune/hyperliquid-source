"""Regression: research/work-items/RE-001-stats-level-byte-115/verify.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-stats-level-byte-115/verify.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('assert sorted(line.split(None, 1)[1]', src)
        self.assertIn("['README.md', 'census.py', 'clock-accessor-5fe2680.objdump.txt', 'compaction-run-5e080f0.objdump.txt', 'condvar-timedwait-606cf20.objdump.txt', 'condvar-wait-606ccb0.objdump.txt', 'condwait-wrapper-60d5530.objdump.txt', 'ctor-6071a00.objdump.txt', 'export_excerpts.py', 'factory-create-6077820.objdump.txt', 'factory-lambda-6071ba0.objdump.txt', 'forwarder-5d48960.objdump.txt', 'frames.txt', 'gen_records.py', 'level-reads.tsv', 'level-writes.tsv', 'lock-wrapper-60d5230.objdump.txt', 'mutex-lock-606ca40.objdump.txt', 'record-hist-606fef0.objdump.txt', 'record-hist-devirt-606ffd0.objdump.txt', 'record-tick-606fba0.objdump.txt', 'records.json', 'relocations.txt', 'stats-marked-fdes.tsv', 'thunk-606ca00.objdump.txt', 'thunk-606cc70.objdump.txt', 'thunk-606cee0.objdump.txt', 'time-math-60d55f0.objdump.txt', 'timer-callers.tsv', 'tls-init-606dd10.objdump.txt', 'verify.py']", src)
if __name__ == "__main__":
    unittest.main()
