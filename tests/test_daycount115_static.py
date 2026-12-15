import sys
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



class LyingBytes(bytes):
    pass


@pytest.mark.parametrize(
    "args", [(LyingBytes(b"x"), True), ("x", True),
             (b"x", 1), (b"x", 0), (b"x", None)]
)
def test_analyze_refuses_inexact_shapes(args):
    # Pure gate only: no materialized node115 needed.
    with pytest.raises((TypeError, ValueError)):
        tool.analyze(*args)
