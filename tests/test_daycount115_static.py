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


class _BytesSubclass(bytes):
    pass


@pytest.mark.parametrize(
    "data", [_BytesSubclass(b"x"), bytearray(b"x"), "x", None, 1]
)
def test_analyze_rejects_non_exact_bytes_data(data):
    with pytest.raises(ValueError, match="Exact bytes data required"):
        tool.analyze(data, strict=False)


@pytest.mark.parametrize("strict", [1, 0, "false", "", None, []])
def test_analyze_rejects_non_bool_strict(strict):
    with pytest.raises(ValueError, match="Exact bool strict required"):
        tool.analyze(b"x", strict=strict)


def test_analyze_exact_bytes_and_bool_reach_target_check():
    # Genuine spellings are unchanged: exact bytes + exact bool pass the
    # type gate and fail only on the captured-target hash/length check.
    with pytest.raises(ValueError, match="Wrong captured target"):
        tool.analyze(b"x", strict=True)


@pytest.mark.parametrize('condition',[1,0,'false','',None,[1]])
def test_require_rejects_non_bool_condition(condition):
    with pytest.raises(ValueError,match='exact bool'):
        tool.require(condition,'checked fact')


@pytest.mark.parametrize('message',[123,None,b'x'])
def test_require_rejects_non_str_message(message):
    with pytest.raises(ValueError,match='exact str'):
        tool.require(True,message)


def test_require_exact_bool_and_str_unchanged():
    tool.require(True,'checked fact')
    with pytest.raises(ValueError,match='checked fact'):
        tool.require(False,'checked fact')

def test_require_refuses_surrogate_message_1915():
    # An exact str holding a lone surrogate passed the type gate,
    # so the refusal carried text that cannot be written as
    # UTF-8 instead of refusing the message itself.
    for ok in (True, False):
        with pytest.raises(ValueError):
            tool.require(ok, '\ud800')
    tool.require(True, 'checked fact')
