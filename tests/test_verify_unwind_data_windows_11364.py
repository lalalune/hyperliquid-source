"""RE-002 #11364: unwind data windows from the builds of verify.py packets, and the rule for the padding cases."""
import importlib.util
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / 'research/work-items/RE-002-i11364-verify-unwind-data-windows'
SPEC = importlib.util.spec_from_file_location('verify_unwind_data_windows', PACKET / 'register.py')
packet = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(packet)
R = packet.R


class VerifyUnwindDataWindows(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.layout = R.Layout(R.unwind.load_target())
        cls.rows, cls.stale = R.committed(cls.layout, R.text_windows())

    def test_committed_files_reproduce(self):
        summary = json.loads((PACKET / 'summary.json').read_text())
        files, shards = R.outputs(self.layout, self.rows, R.Counter(summary['left_out']))
        for name, blob in files.items():
            self.assertEqual((PACKET / name).read_bytes(), blob, name)
        index = json.loads((ROOT / 'research/data-windows.json').read_text())
        for path, doc in shards.items():
            self.assertEqual(json.loads((ROOT / path).read_text()), doc)
            self.assertIn(path, index['shards'])

    def test_no_window_of_another_packet_is_covered(self):
        others = R.other_data_windows()
        for section, va, blob, *_ in self.rows:
            self.assertFalse(R.overlaps(others, va, va + len(blob)), f'{section} {va:#x}')

    def test_controls_are_rejected(self):
        packet.self_test(self.layout, self.rows)

    def test_header_entries_and_padding_rule(self):
        for script, option in (('hdr.py', '--check'), ('hdr.py', '--self-test'), ('position.py', '--check'), ('position.py', '--self-test')):
            run = subprocess.run([sys.executable, str(PACKET / script), option], cwd=ROOT, capture_output=True, text=True)
            self.assertEqual(run.returncode, 0, run.stderr)


if __name__ == '__main__':
    unittest.main()
