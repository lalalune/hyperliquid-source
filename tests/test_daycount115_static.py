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


def test_inexact_shapes_refused():
    class LyingBytes(bytes):
        pass

    class AliasStr(str):
        pass

    for make in (lambda: tool.require(1, "x"),
                 lambda: tool.require(True, AliasStr("x")),
                 lambda: tool.days_from_civil(True, 1, 1),
                 lambda: tool.days_from_civil(1970, 1.0, 1),
                 lambda: tool.days_from_civil(1970, 1, True),
                 lambda: tool.analyze(LyingBytes(b"x")),
                 lambda: tool.analyze("x"),
                 lambda: tool.analyze(b"x", strict=1)):
        with pytest.raises((TypeError, ValueError)):
            make()
    tool.require(True, "x")
    assert tool.days_from_civil(1970, 1, 1) == 0
