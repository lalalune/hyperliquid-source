"""Negated __main__ guard routing for tools/run_tests.py."""
import importlib.util
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    'isolated_runner_negated_main', ROOT / 'tools/run_tests.py')
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)


class NegatedMainGuardTests(unittest.TestCase):
    def route(self, source):
        with tempfile.TemporaryDirectory() as folder:
            tests = Path(folder)
            path = tests / 'test_script_suite.py'
            path.write_text(source)
            return runner.test_command([sys.executable], tests, path), path

    def test_else_of_negated_guard_is_a_script_suite(self):
        command, path = self.route(
            "def check():\n    assert False\n"
            "if __name__ != '__main__':\n    pass\n"
            "else:\n    check()\n")
        self.assertEqual(command, [sys.executable, str(path)])

    def test_negated_guard_without_else_is_not_a_script_suite(self):
        command, path = self.route(
            "if __name__ != '__main__':\n    pass\n")
        self.assertIn('unittest', command)


if __name__ == '__main__':
    unittest.main()
