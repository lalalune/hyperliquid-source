"""RE-010-i3912-action-wire-unwind-records: stored compiled unwind records against node #115, the current action-wire list, and controls."""
import json
import re
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-010-i3912-action-wire-unwind-records'
sys.path.insert(0, str(ROOT / 'tools'))
import unwind_compare_115 as unwind  # noqa: E402
import unwind_registry  # noqa: E402


class ActionWireUnwindRecords(unittest.TestCase):
    def run_script(self, *args):
        done = subprocess.run([sys.executable, '-B', *map(str, args)], cwd=ROOT, capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        return done.stdout

    def test_records_equal_and_the_list_is_read_again(self):
        out = self.run_script(PACKET / 'records.py', '--check')
        rows = (PACKET / 'unwind.jsonl').read_text().splitlines()
        self.assertIn(f'{len(rows)} stored records compared', out)
        self.assertRegex(out, r'action-wire list now: [1-9]\d* functions')

    def test_changed_records_are_refused(self):
        out = self.run_script(PACKET / 'records.py', '--self-test')
        counts = [int(n) for n in re.findall(r"seen': (\d+)", out)]
        self.assertGreaterEqual(len(counts), 4)
        self.assertTrue(all(counts))

    def test_registry_importer_has_every_record(self):
        rel = PACKET.relative_to(ROOT).as_posix() + '/unwind.jsonl'
        self.assertIn(rel, unwind_registry.COMPILED_RECORD_LEDGERS)
        merged = unwind_registry.import_ledgers(unwind.load_target())
        for row in map(json.loads, (PACKET / 'unwind.jsonl').read_text().splitlines()):
            self.assertIn(merged[row['start']]['result'], ('equal', row['result']), hex(row['start']))

    def test_usd_parser(self):
        out = self.run_script(PACKET / 'usd.py', '--check')
        self.assertIn('707 bytes, 667 compiled and equal, 10 fields', out)
        self.assertIn('unwind record equal; registered from here: yes', out)


if __name__ == '__main__':
    unittest.main()
