"""Model the node #115 JSON fallback after a significand can no longer fit u64."""

from dataclasses import dataclass

from tools.re19_json_number_tail_115 import DEFAULT, finish_model

U64_MAX = (1 << 64) - 1


def _exact_int(value, name):
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value


def _validate_entry(data, cursor, coefficient, positive):
    """Refuse loose spellings of the retained significand state.

    The caller hands over exact bytes, a cursor into them, the
    retained u64 coefficient and the sign as a bool.  Without this
    gate a list of byte values is walked as the input (its slices
    never equal b"e"/b"E", so an exponent is silently treated as
    the end of the number), a str crashes in the digit compare, a
    negative cursor reads from the end of the input, a coefficient
    past u64 rides into the exponent handoff, and positive=1 is
    stored in the handoff where a bool belongs.
    """
    if type(data) is not bytes:
        raise ValueError("data must be exact bytes")
    _exact_int(cursor, "cursor")
    if not 0 <= cursor <= len(data):
        raise ValueError("cursor is outside the input")
    _exact_int(coefficient, "coefficient")
    if not 0 <= coefficient <= U64_MAX:
        raise ValueError("coefficient does not fit u64")
    if type(positive) is not bool:
        raise ValueError("positive must be an exact bool")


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
    _validate_entry(data, cursor, coefficient, positive)
    end = digit_end(data, cursor)
    scale = end - cursor
    if data[end:end + 1] == b".":
        return after_dot(data, end, coefficient, scale, positive, env)
    return after_digits(data, end, coefficient, scale, positive, env)


def finish_long_fraction(data, cursor, coefficient, scale, positive, env):
    """Consume overflowing fractional digits without changing coefficient or scale."""
    _validate_entry(data, cursor, coefficient, positive)
    _exact_int(scale, "scale")
    return after_digits(data, digit_end(data, cursor), coefficient, scale, positive, env)
