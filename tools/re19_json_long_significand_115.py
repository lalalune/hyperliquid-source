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


def _buffer(data):
    # The fallback walks a byte buffer: only a bytes-like buffer
    # models it. A str raises TypeError at the digit comparisons,
    # and a list of ints would alias the bytes the cursor walks.
    if not isinstance(data, (bytes, bytearray, memoryview)) or (
            isinstance(data, memoryview) and data.itemsize != 1):
        raise ValueError("data must be a bytes-like buffer: %r" % (data,))
    return bytes(data)


def _cursor(data, cursor):
    # The cursor is a byte offset into the buffer: a bool/float
    # spelling aliases an offset (and leaks into the result), and
    # a negative offset wraps to the buffer's tail.
    if type(cursor) is not int or not 0 <= cursor <= len(data):
        raise ValueError("cursor is not a byte offset: %r" % (cursor,))
    return cursor


def _coefficient(coefficient):
    # The retained coefficient is the u64 the caller kept when the
    # next digit overflowed: bool/float spellings and values past
    # u64::MAX are not that coefficient.
    if type(coefficient) is not int or not 0 <= coefficient <= U64_MAX:
        raise ValueError("coefficient is not a u64: %r" % (coefficient,))
    return coefficient


def _scale(scale):
    # The scale is a signed i32: a bool/float spelling is refused
    # here, an exact int past the i32 range keeps OverflowError.
    if type(scale) is not int:
        raise ValueError("scale is not an exact integer: %r" % (scale,))
    if not -(1 << 31) <= scale < (1 << 31):
        raise OverflowError("decimal scale does not fit i32")
    return scale


def _positive(positive):
    if type(positive) is not bool:
        raise ValueError("positive is not a bool: %r" % (positive,))
    return positive


def after_digits(data, cursor, coefficient, scale, positive, env):
    data = _buffer(data)
    cursor = _cursor(data, cursor)
    scale = _scale(scale)
    coefficient = _coefficient(coefficient)
    positive = _positive(positive)
    if data[cursor:cursor + 1] in (b"e", b"E"):
        return ExponentHandoff(coefficient, scale, positive, cursor)
    trace = []
    tag, bits = finish_model(coefficient, scale, positive, env, DEFAULT, trace, {"idx": cursor})
    if tag == 3:
        return ParseError(trace[-1][1], cursor)
    return FloatResult(bits, cursor)


def after_dot(data, cursor, coefficient, scale, positive, env):
    data = _buffer(data)
    cursor = _cursor(data, cursor) + 1
    if cursor == len(data):
        return ParseError(5, cursor)
    if not 48 <= data[cursor] <= 57:
        return ParseError(13, cursor)
    # The coefficient and scale are first read by the digit loop,
    # so they are read exactly here: the two error arms above
    # return without reading them, as before.
    coefficient = _coefficient(coefficient)
    if type(scale) is not int:
        raise ValueError("scale is not an exact integer: %r" % (scale,))
    while cursor < len(data) and 48 <= data[cursor] <= 57:
        candidate = coefficient * 10 + (data[cursor] - 48)
        if candidate > U64_MAX:
            return finish_long_fraction(data, cursor, coefficient, scale, positive, env)
        coefficient = candidate
        scale -= 1
        cursor += 1
    return after_digits(data, cursor, coefficient, scale, positive, env)


def digit_end(data, cursor):
    data = _buffer(data)
    cursor = _cursor(data, cursor)
    while cursor < len(data) and 48 <= data[cursor] <= 57:
        cursor += 1
    return cursor


def finish_long_whole(data, cursor, coefficient, positive, env):
    """Consume overflowing integer digits and use their count as positive scale.

    The caller has retained a u64 and positioned the cursor at the first digit
    that did not fit. A subsequent fraction can still contribute digits that
    fit the retained coefficient.
    """
    data = _buffer(data)
    cursor = _cursor(data, cursor)
    end = digit_end(data, cursor)
    scale = end - cursor
    if data[end:end + 1] == b".":
        return after_dot(data, end, coefficient, scale, positive, env)
    return after_digits(data, end, coefficient, scale, positive, env)


def finish_long_fraction(data, cursor, coefficient, scale, positive, env):
    """Consume overflowing fractional digits without changing coefficient or scale."""
    return after_digits(data, digit_end(data, cursor), coefficient, scale, positive, env)
