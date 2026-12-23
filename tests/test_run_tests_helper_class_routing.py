"""A bare Test* helper class must not route a script suite to pytest."""
import importlib.util
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location(
    'run_tests', ROOT / 'tools' / 'run_tests.py')
run_tests = importlib.util.module_from_spec(spec)
spec.loader.exec_module(run_tests)


def command_for(source):
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / 'test_sample.py'
        path.write_text(source, encoding='utf-8')
        return run_tests.test_command([sys.executable], directory, path), path


class HelperClassRoutingTest(unittest.TestCase):
    def test_helper_class_script_suite_runs_as_script(self):
        source = (
            'class TestVector:\n'
            '    test_count = 3\n'
            '    def __init__(self, x):\n'
            '        self.x = x\n'
            '\n'
            "if __name__ == '__main__':\n"
            '    assert TestVector(2).x == 2\n'
            "    print('script ok')\n")
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'test_sample.py'
            path.write_text(source, encoding='utf-8')
            command = run_tests.test_command(
                [sys.executable], directory, path)
            self.assertEqual(command, [sys.executable, str(path)])
            result = subprocess.run(
                command, capture_output=True, text=True, check=False)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn('script ok', result.stdout)

    def test_real_pytest_class_still_routes_to_pytest(self):
        command, _ = command_for(
            'class TestWidget:\n'
            '    def test_size(self):\n'
            '        assert True\n')
        self.assertIn('pytest', command)

    def test_inherited_pytest_class_still_routes_to_pytest(self):
        command, _ = command_for(
            'from helpers import WidgetBase\n'
            '\n'
            'class TestWidget(WidgetBase):\n'
            '    pass\n')
        self.assertIn('pytest', command)


if __name__ == '__main__':
    unittest.main()
