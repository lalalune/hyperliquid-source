"""REA CLI output that is not UTF-8 is a clean refusal, not a raw decode error."""
import sys
from pathlib import Path
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'tools'))
import rea_smoke


class RunUtf8Tests(unittest.TestCase):
    def test_non_utf8_stdout_is_a_clean_system_exit(self):
        command = [sys.executable, '-c',
                   'import sys; sys.stdout.buffer.write(b"\\xff\\xfe")']
        with self.assertRaisesRegex(SystemExit, 'not valid UTF-8'):
            rea_smoke._run(command)

    def test_non_utf8_stderr_on_failure_is_a_clean_system_exit(self):
        command = [sys.executable, '-c',
                   'import sys; sys.stderr.buffer.write(b"\\xff"); '
                   'sys.exit(3)']
        with self.assertRaisesRegex(SystemExit, 'not valid UTF-8'):
            rea_smoke._run(command)

    def test_utf8_output_still_returns(self):
        command = [sys.executable, '-c', 'print("7.2.0")']
        self.assertEqual(rea_smoke._run(command), '7.2.0\n')


if __name__ == '__main__':
    unittest.main()
