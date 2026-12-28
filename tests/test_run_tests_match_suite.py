"""Match-suite definition routing for tools/run_tests.py."""
import importlib.util
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    'isolated_runner_match_suite', ROOT / 'tools/run_tests.py')
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)


class MatchSuiteTests(unittest.TestCase):
    def route(self, source):
        with tempfile.TemporaryDirectory() as folder:
            tests = Path(folder)
            path = tests / 'test_match_suite.py'
            path.write_text(source)
            return runner.test_command([sys.executable], tests, path)

    def test_function_defined_in_match_case_routes_to_pytest(self):
        command = self.route(
            "match 1:\n    case 1:\n"
            "        def test_x():\n            assert False\n")
        self.assertIn('pytest', command)

    def test_plain_function_still_routes_to_pytest(self):
        command = self.route("def test_x():\n    assert False\n")
        self.assertIn('pytest', command)


if __name__ == '__main__':
    unittest.main()
