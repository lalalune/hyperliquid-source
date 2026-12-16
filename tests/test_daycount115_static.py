import os
import sys
import unittest
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import daycount115_static as tool


def test_days_from_civil_valid_dates():
    assert tool.days_from_civil(1970, 1, 1) == 0
    assert tool.days_from_civil(2024, 2, 29) == tool.days_from_civil(2024, 3, 1) - 1
    assert tool.days_from_civil(2000, 2, 29) == tool.days_from_civil(2000, 3, 1) - 1


@pytest.mark.parametrize(
    "date", [(2023, 2, 29), (2023, 2, 31), (1900, 2, 29), (2023, 4, 31)]
)
def test_days_from_civil_rejects_nonexistent_dates(date):
    with pytest.raises(ValueError, match="Bounded calendar fields"):
        tool.days_from_civil(*date)



class Daycount115StaticExactShapeTests(unittest.TestCase):
    def test_inexact_inputs_refused(self):
        import importlib.util
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        __import__('sys').path.insert(0, os.path.join(root, 'tools'))
        spec = importlib.util.spec_from_file_location(
            'tool_exact', os.path.join(root, 'tools', 'daycount115_static.py'))
        tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(tool)
        class _S(str):
            pass
        tool._exact_tables()
        with self.assertRaises(ValueError):
            tool.require(1, 'x')
        with self.assertRaises(ValueError):
            tool.require(True, _S('x'))
        with self.assertRaises(ValueError):
            tool.analyze(b'x', strict=1)
        self.assertEqual(tool.days_from_civil(1970, 1, 1), 0)
        self.assertEqual(tool.days_from_civil(2000, 2, 29), 11016)

