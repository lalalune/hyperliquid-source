"""Regression: research/work-items/RE-001-systemclock-wrapper-vtable-115/verify.py must not false-pass on weakened manifest evidence."""
import unittest
from pathlib import Path
TARGET = Path(__file__).resolve().parents[1] / 'research/work-items/RE-001-systemclock-wrapper-vtable-115/verify.py'
class ExactEvidenceTests(unittest.TestCase):
    def test_exact_check_required(self):
        src = TARGET.read_text(encoding="utf-8")
        self.assertIn('assert sorted(line.split(None, 1)[1]', src)
        self.assertIn("['README.md', 'areequivalent-609dc40.objdump.txt', 'callers.tsv', 'census.py', 'configureoptions-609d0e0.objdump.txt', 'cpumicros-fwd-5fcc360.objdump.txt', 'cpunanos-fwd-5fcc380.objdump.txt', 'ctor-5fd0090.objdump.txt', 'emu-cpumicros-6025a30.objdump.txt', 'emu-cpunanos-6025a10.objdump.txt', 'emu-getcurrenttime-6025eb0.objdump.txt', 'emu-name-60257a0.objdump.txt', 'emu-nowmicros-60259e0.objdump.txt', 'emu-nownanos-60259a0.objdump.txt', 'emu-sleep-6025b40.objdump.txt', 'export_excerpts.py', 'frames.txt', 'gen_records.py', 'getid-5d32a30.objdump.txt', 'getoption-609d760.objdump.txt', 'getoptionname-609d980.objdump.txt', 'getoptionsptr-5d2e090.objdump.txt', 'nowmicros-5d4d490.objdump.txt', 'nownanos-fwd-5fcc340.objdump.txt', 'optionsareequal-6095710.objdump.txt', 'parseoption-60986b0.objdump.txt', 'posix-cpumicros-5fe1480.objdump.txt', 'posix-cpunanos-5fe1430.objdump.txt', 'posix-name-5fe0fe0.objdump.txt', 'posix-slot17-null-5d2ca00.objdump.txt', 'posix-slot18-5fe0ff0.objdump.txt', 'prepareoptions-5fcf590.objdump.txt', 'records.json', 'relocations.txt', 'serializeoptions-5fcdae0.objdump.txt', 'sleep-5dd41a0.objdump.txt', 'slot04-emptystring-5d32560.objdump.txt', 'slot08-emptystatus-60956f0.objdump.txt', 'slot17-wrapped-5fcc3f0.objdump.txt', 'timetostring-5fcc3a0.objdump.txt', 'validateoptions-6096790.objdump.txt', 'verify.py', 'vtables.tsv']", src)
if __name__ == "__main__":
    unittest.main()
