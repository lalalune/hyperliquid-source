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


def _exact_data(data):
    # The fallback walks the caller's byte buffer: indexing yields
    # digit bytes and slices are compared with b"e"/b"E"/b".". A
    # str crashes raw in the digit comparisons, a list of ints is
    # walked as the buffer while its slices never equal the byte
    # markers (an exponent is silently read as the end of the
    # number), and other bytes-like spellings are not the buffer
    # the caller retained. Require the exact bytes.
    if type(data) is not bytes:
        raise ValueError("data must be exact bytes")
    return data


def _exact_cursor(data, cursor, allow_end=True):
    # The cursor is a byte offset into data. A bool leaks into the
    # result cursor, a float crashes raw on indexing, a negative
    # cursor reads the buffer from its tail, and a cursor past the
    # buffer is accepted as an end position nobody reached.
    if type(cursor) is not int:
        raise ValueError("cursor must be an exact integer")
    limit = len(data) if allow_end else len(data) - 1
    if not 0 <= cursor <= limit:
        raise ValueError("cursor must lie inside the data")
    return cursor


def _exact_coefficient(coefficient):
    # The retained coefficient is by construction the u64 the
    # caller kept when the significand stopped fitting. A bool,
    # float, negative, or wider value rides into the exponent
    # handoff or the scaling tail as a coefficient the native
    # fallback never holds.
    if type(coefficient) is not int or not 0 <= coefficient <= U64_MAX:
        raise ValueError("coefficient must be an exact u64")
    return coefficient


def _exact_scale(scale):
    # The decimal scale is a signed i32 count. A float crashes raw
    # in the tail's mask arithmetic and a bool aliases scale 1;
    # the i32 range itself keeps its OverflowError in after_digits.
    if type(scale) is not int:
        raise ValueError("scale must be an exact integer")
    return scale


def _exact_positive(positive):
    # The sign is a bool: it is stored in the exponent handoff and
    # read by the tail's sign step. An int, float, or string
    # spelling aliases the bool it is truthy or falsy as.
    if type(positive) is not bool:
        raise ValueError("positive must be an exact bool")
    return positive


def _exact_env(env):
    # finish_model reads env["table"][c] on every scaling finish
    # and env["scale"] inside its big-scale loop. A non-dict env
    # crashes raw on the string index, a string table is indexed
    # by character, an int table entry is silently read as the
    # f64 power of ten it aliases, and a non-float scale crashes
    # raw in the division. Require the documented env shape: an
    # exact dict whose table is an exact list of exact floats and
    # whose scale is an exact float. A missing key or a table too
    # short for the scale keeps its KeyError/IndexError, mirroring
    # a fault on state the model was not handed.
    if type(env) is not dict:
        raise ValueError("env must be an exact dict")
    # A str-subclass key hash/eq-matches "table"/"scale", so
    # plain subscript would read the scaling env from a key
    # that is not the field name. Only an exact str key spells
    # the field; a missing one keeps its KeyError.
    for name in ("table", "scale"):
        if not any(type(key) is str and key == name for key in env):
            raise KeyError(name)
    table = env["table"]
    if type(table) is not list or any(type(v) is not float for v in table):
        raise ValueError("env table must be an exact list of floats")
    if type(env["scale"]) is not float:
        raise ValueError("env scale must be an exact float")
    return env


def _exact_state(data, cursor, coefficient, scale, positive, allow_end=True):
    _exact_data(data)
    _exact_cursor(data, cursor, allow_end)
    _exact_coefficient(coefficient)
    _exact_scale(scale)
    _exact_positive(positive)


def after_digits(data, cursor, coefficient, scale, positive, env):
    _exact_state(data, cursor, coefficient, scale, positive)
    if not -(1 << 31) <= scale < (1 << 31):
        raise OverflowError("decimal scale does not fit i32")
    if data[cursor:cursor + 1] in (b"e", b"E"):
        return ExponentHandoff(coefficient, scale, positive, cursor)
    _exact_env(env)
    trace = []
    tag, bits = finish_model(coefficient, scale, positive, env, DEFAULT, trace, {"idx": cursor})
    if tag == 3:
        return ParseError(trace[-1][1], cursor)
    return FloatResult(bits, cursor)


def after_dot(data, cursor, coefficient, scale, positive, env):
    # The cursor names the "." byte, so it must lie inside the
    # buffer; a cursor at the end names no dot and crashed raw on
    # the byte after it.
    _exact_state(data, cursor, coefficient, scale, positive, allow_end=False)
    # The cursor must name the dot itself: any other byte eaten
    # here invents a fraction (b"15" read as 1.5).
    if data[cursor] != 0x2E:
        raise ValueError("cursor must name the dot")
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
    _exact_data(data)
    _exact_cursor(data, cursor)
    while cursor < len(data) and 48 <= data[cursor] <= 57:
        cursor += 1
    return cursor


def finish_long_whole(data, cursor, coefficient, positive, env):
    """Consume overflowing integer digits and use their count as positive scale.

    The caller has retained a u64 and positioned the cursor at the first digit
    that did not fit. A subsequent fraction can still contribute digits that
    fit the retained coefficient.
    """
    _exact_data(data)
    _exact_cursor(data, cursor)
    _exact_coefficient(coefficient)
    _exact_positive(positive)
    end = digit_end(data, cursor)
    scale = end - cursor
    if data[end:end + 1] == b".":
        return after_dot(data, end, coefficient, scale, positive, env)
    return after_digits(data, end, coefficient, scale, positive, env)


def finish_long_fraction(data, cursor, coefficient, scale, positive, env):
    """Consume overflowing fractional digits without changing coefficient or scale."""
    _exact_state(data, cursor, coefficient, scale, positive)
    # The cursor names the first overflowing fractional digit:
    # at a dot (or the end) nothing is consumed and the
    # fraction would be left behind a success result.
    if cursor >= len(data) or not 48 <= data[cursor] <= 57:
        raise ValueError("cursor must name a fractional digit")
    return after_digits(data, digit_end(data, cursor), coefficient, scale, positive, env)
