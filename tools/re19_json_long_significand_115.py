"""Model the node #115 JSON fallback after a significand can no longer fit u64."""

from dataclasses import dataclass

from tools.re19_json_number_tail_115 import DEFAULT, finish_model

U64_MAX = (1 << 64) - 1


@dataclass(frozen=True)
class FloatResult:
    bits: int
    cursor: int


@dataclass(frozen=True)
class ExponentHandoff:
    coefficient: int
    scale: int
    positive: bool
    cursor: int


@dataclass(frozen=True)
class ParseError:
    code: int
    cursor: int


def after_digits(data, cursor, coefficient, scale, positive, env):
    if not -(1 << 31) <= scale < (1 << 31):
        raise OverflowError("decimal scale does not fit i32")
    if data[cursor:cursor + 1] in (b"e", b"E"):
        return ExponentHandoff(coefficient, scale, positive, cursor)
    trace = []
    tag, bits = finish_model(coefficient, scale, positive, env, DEFAULT, trace, {"idx": cursor})
    if tag == 3:
        return ParseError(trace[-1][1], cursor)
    return FloatResult(bits, cursor)


def after_dot(data, cursor, coefficient, scale, positive, env):
    cursor += 1
    if cursor == len(data):
        return ParseError(5, cursor)
    if not 48 <= data[cursor] <= 57:
        return ParseError(13, cursor)
    while cursor < len(data) and 48 <= data[cursor] <= 57:
        candidate = coefficient * 10 + (data[cursor] - 48)
        if candidate > U64_MAX:
            return finish_long_fraction(data, cursor, coefficient, scale, positive, env)
        coefficient = candidate
        scale -= 1
        cursor += 1
    return after_digits(data, cursor, coefficient, scale, positive, env)


def digit_end(data, cursor):
    while cursor < len(data) and 48 <= data[cursor] <= 57:
        cursor += 1
    return cursor


def finish_long_whole(data, cursor, coefficient, positive, env):
    """Consume overflowing integer digits and use their count as positive scale.

    The caller has retained a u64 and positioned the cursor at the first digit
    that did not fit. A subsequent fraction can still contribute digits that
    fit the retained coefficient.
    """
    end = digit_end(data, cursor)
    scale = end - cursor
    if data[end:end + 1] == b".":
        return after_dot(data, end, coefficient, scale, positive, env)
    return after_digits(data, end, coefficient, scale, positive, env)


def finish_long_fraction(data, cursor, coefficient, scale, positive, env):
    """Consume overflowing fractional digits without changing coefficient or scale."""
    return after_digits(data, digit_end(data, cursor), coefficient, scale, positive, env)
