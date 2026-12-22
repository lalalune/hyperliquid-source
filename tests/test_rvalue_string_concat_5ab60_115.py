"""Model tests for node #115 routine 0x5d5ab60 (rvalue string concat)."""
from tools.rvalue_string_concat_5ab60_115 import (
    MAX_SIZE, LengthError, capacity, concat, empty_sso, make_string)


def test_empty_plus_empty_is_append_sso():
    result, path, lhs_after, _ = concat(empty_sso(), empty_sso())
    assert path == "append" and result["bytes"] == b"" and result["sso"]


def test_short_plus_short_under_15_is_append_sso_copy():
    lhs = make_string(b"hello")
    rhs = make_string(b" world")
    result, path, lhs_after, _ = concat(lhs, rhs)
    assert path == "append"
    assert result["bytes"] == b"hello world" and result["sso"]
    assert lhs_after == empty_sso()


def test_short_plus_short_over_15_is_append_heap_and_lhs_reset():
    lhs = make_string(b"0123456789abcdef")
    rhs = make_string(b"XYZ")
    result, path, lhs_after, _ = concat(lhs, rhs)
    assert path == "append"
    assert result["bytes"] == b"0123456789abcdefXYZ" and not result["sso"]
    assert lhs_after == empty_sso()  # heap lhs stolen, reset to empty SSO


def test_heap_lhs_with_capacity_is_append():
    lhs = make_string(b"ab", capacity=64, sso=False)
    rhs = make_string(b"cd", capacity=64, sso=False)
    result, path, lhs_after, rhs_after = concat(lhs, rhs)
    assert path == "append" and result["bytes"] == b"abcd"
    assert lhs_after == empty_sso() and rhs_after == rhs


def test_heap_lhs_overflow_into_roomy_rhs_is_insert():
    lhs = make_string(b"a" * 20, capacity=20, sso=False)
    rhs = make_string(b"b" * 10, capacity=64, sso=False)
    result, path, lhs_after, rhs_after = concat(lhs, rhs)
    assert path == "insert"
    assert result["bytes"] == b"a" * 20 + b"b" * 10
    assert lhs_after == lhs and rhs_after == "moved_from"


def test_heap_lhs_overflow_into_tight_rhs_is_append():
    lhs = make_string(b"a" * 20, capacity=20, sso=False)
    rhs = make_string(b"b" * 10, capacity=10, sso=False)
    result, path, _, _ = concat(lhs, rhs)
    assert path == "append"


def test_boundary_15_is_sso_16_is_heap():
    result15, _, _, _ = concat(make_string(b"a" * 10), make_string(b"b" * 5))
    result16, _, _, _ = concat(make_string(b"a" * 10), make_string(b"b" * 6))
    assert result15["sso"] and not result16["sso"]


def test_append_path_length_overflow_raises():
    lhs = make_string(b"a", capacity=MAX_SIZE, sso=False)
    rhs = make_string(b"b" * 10, capacity=10, sso=False)
    # total <= lhs capacity would be append; force the overflow branch
    # by shrinking lhs capacity below total while rhs stays tight.
    lhs = make_string(b"a", capacity=1, sso=False)
    try:
        # total is tiny here, so this must NOT raise; the real guard
        # only fires when total exceeds MAX_SIZE, checked below.
        concat(lhs, rhs)
    except LengthError:
        raise AssertionError("small concat must not raise")
    big_lhs = {"bytes": b"a" * 10, "capacity": 10, "sso": False}
    big_rhs = {"bytes": b"b" * 10, "capacity": 10, "sso": False}
    import tools.rvalue_string_concat_5ab60_115 as m
    orig = m.MAX_SIZE
    try:
        m.MAX_SIZE = 15  # shrink the cap so total 20 overflows it
        try:
            m.concat(big_lhs, big_rhs)
        except LengthError as exc:
            assert str(exc) == "basic_string::append"
        else:
            raise AssertionError("overflow concat must raise")
    finally:
        m.MAX_SIZE = orig


def test_capacity_read_at_qword_width():
    # Capacity is the +0x10 qword: 2**64 + 5 reads as 5, so a
    # total of 20 exceeds lhs capacity but fits rhs -> insert.
    lhs = make_string(b"a" * 10, capacity=(1 << 64) + 5, sso=False)
    rhs = make_string(b"b" * 10, capacity=20, sso=False)
    assert lhs["capacity"] == 5
    _result, path, _la, _ra = concat(lhs, rhs)
    assert path == "insert"
    # A wrapped capacity stored after construction reads the same.
    lhs2 = {"bytes": b"a" * 10, "capacity": (1 << 64) + 5,
            "sso": False}
    _result, path, _la, _ra = concat(lhs2, rhs)
    assert path == "insert"

def test_native_width_exactness():
    # String data is a byte buffer and capacity a qword: a list
    # of ints must not decode as data and bool capacity must not
    # alias 1; bytearray data concatenates identically.
    assert make_string(bytearray(b"ab"))["bytes"] == b"ab"
    for fn in (lambda: make_string([97, 98]),
               lambda: make_string(b"ab", capacity=True, sso=False),
               lambda: concat({"bytes": [97], "capacity": 0,
                               "sso": True}, empty_sso()),
               lambda: concat(empty_sso(),
                              {"bytes": [98], "capacity": 0,
                               "sso": True})):
        try:
            fn()
        except ValueError:
            pass
        else:
            raise AssertionError("bool/list native field not refused")


def test_heap_result_capacity_is_usable():
    result, path, _lhs_after, _rhs_after = concat(
        make_string(b"0123456789abcdef"), make_string(b"XYZ"))
    assert path == "append" and not result["sso"]
    assert result["capacity"] == len(result["bytes"])
    assert capacity(result) == len(result["bytes"])
    again, _path, _l, _r = concat(result, make_string(b"!"))
    assert again["bytes"] == b"0123456789abcdefXYZ!"
    # Insert path move-constructs rhs, so its capacity survives.
    inserted, path, _l, _r = concat(
        make_string(b"a" * 20, capacity=20, sso=False),
        make_string(b"b" * 10, capacity=64, sso=False))
    assert path == "insert" and inserted["capacity"] == 64
    # Append into a roomy heap lhs keeps that buffer's capacity.
    appended, path, _l, _r = concat(
        make_string(b"a" * 20, capacity=64, sso=False),
        make_string(b"b" * 10, capacity=10, sso=False))
    assert path == "append" and appended["capacity"] == 64


def test_grown_capacity_doubles_like_libstdcxx():
    # (lhs length, lhs heap capacity or None for SSO, rhs length, result capacity)
    for size, cap, extra, expected in (
            (20, 20, 10, 40), (20, 20, 20, 40), (20, 20, 21, 41),
            (10, None, 6, 30), (15, None, 15, 30), (15, None, 16, 31)):
        lhs = make_string(b"a" * size, capacity=cap, sso=cap is None)
        rhs = make_string(b"b" * extra, capacity=extra, sso=extra <= 15)
        result, path, _l, _r = concat(lhs, rhs)
        assert path == "append" and result["capacity"] == expected


def test_short_heap_append_keeps_reserved_buffer_and_resets_lhs():
    lhs = make_string(b"ab", 64, False)
    result, path, after, _ = concat(lhs, make_string(b"cd"))
    assert (path, result, after) == ("append", make_string(b"abcd", 64, False), empty_sso())
    # A second operation must still see the reserved 64-byte buffer.
    again, path, _, _ = concat(result, make_string(b"x" * 16, 32, False))
    assert (path, capacity(again)) == ("append", 64)


def test_sso_copy_tails_all_reset_source():
    for n in range(16):
        data = bytes(range(n))
        result, path, after, _ = concat(make_string(data), empty_sso())
        assert (result, path, after) == (make_string(data), "append", empty_sso())


def test_grown_capacity_drives_next_path_choice():
    result, path, _, _ = concat(make_string(b"a" * 10), make_string(b"b" * 6))
    assert (path, result["sso"], capacity(result)) == ("append", False, 30)
    again, path, _, _ = concat(result, make_string(b"xx", 24, False))
    assert (path, capacity(again)) == ("append", 30)


def test_capacity_width_and_conditional_rhs_read():
    bad = {"bytes": b"x", "capacity": True, "sso": False}
    lhs = make_string(b"a" * 20, (1 << 64) + 64, False)
    result, path, _, _ = concat(lhs, bad)
    assert (path, capacity(result)) == ("append", 64)
    for invalid in (True, None, [], 1.0):
        try:
            concat(make_string(b"a" * 20, 20, False), dict(bad, capacity=invalid))
        except ValueError:
            continue
        raise AssertionError("invalid capacity accepted when read")


def test_exact_string_shapes_and_sso_flag():
    class Lying(dict):
        def __getitem__(self, key):
            return {"bytes": b"ab", "capacity": 64, "sso": False}[key]

    class LyingBytes(bytes):
        pass

    for fn in (lambda: concat(Lying(), empty_sso()),
               lambda: concat(empty_sso(), Lying()),
               lambda: capacity(Lying()),
               lambda: make_string(b"ab", sso="false"),
               lambda: make_string(b"ab", sso=1),
               lambda: make_string(LyingBytes(b"ab")),
               lambda: concat({"bytes": b"a" * 20, "capacity": 64,
                               "sso": "false"}, empty_sso()),
               lambda: concat({"bytes": b"ab", "capacity": 0,
                               "sso": []}, empty_sso())):
        try:
            fn()
        except ValueError:
            continue
        raise AssertionError("lying string shape or sso accepted")
    result, path, _la, _ra = concat(make_string(b"ab"),
                                    make_string(bytearray(b"cd")))
    assert (result["bytes"], path) == (b"abcd", "append")


def test_string_fields_read_from_exact_stored_keys():
    # A str-subclass key hash-equals the documented field name,
    # so subscripting spelled bytes/capacity/sso from a field
    # nobody stored under that name.
    class SubStr(str):
        pass

    def respell(string, name):
        string[SubStr(name)] = string.pop(name)
        return string

    for fn in (lambda: concat(respell(make_string(b"ab"), "bytes"),
                              empty_sso()),
               lambda: concat(empty_sso(),
                              respell(make_string(b"cd"), "sso")),
               lambda: capacity(respell(
                   make_string(b"a" * 20, 64, False), "capacity"))):
        try:
            fn()
        except KeyError:
            continue
        raise AssertionError("str-subclass field key accepted")
    # Unread arms stay unread: rhs capacity/sso are not loaded
    # when the total fits lhs capacity (append path), and the
    # capacity field is not loaded for an SSO string.
    rhs = respell(respell(make_string(b"cd", 64, False),
                          "capacity"), "sso")
    result, path, _la, _ra = concat(
        make_string(b"ab", 64, False), rhs)
    assert (result["bytes"], path) == (b"abcd", "append")
    assert capacity(respell(make_string(b"ab"), "capacity")) == 15


def test_strided_memoryview_string_refused():
    # bytes() would compact every other byte into a string that
    # exists nowhere contiguously in the caller buffer.
    for fn in (lambda: make_string(memoryview(b"aXbX")[::2]),
               lambda: concat({"bytes": memoryview(b"aXbX")[::2],
                               "capacity": 0, "sso": True},
                              empty_sso()),
               lambda: concat(empty_sso(),
                              {"bytes": memoryview(b"cXdX")[::2],
                               "capacity": 0, "sso": True})):
        try:
            fn()
        except ValueError:
            continue
        raise AssertionError("strided string view accepted")
    assert make_string(memoryview(b"ab"))["bytes"] == b"ab"

    # A contiguous multi-dimensional cast passes c_contiguous
    # yet bytes() flattens it into a string nobody stored flat.
    try:
        make_string(memoryview(b"ab\x00\x00").cast("B", [2, 2]))
    except ValueError:
        pass
    else:
        raise AssertionError("multi-dimensional string view accepted")


def test_lying_metaclass_buffer_subclass_refused():
    # Tuple membership compared the subclass itself with ==, so a
    # metaclass answering True for every class let a bytes/bytearray
    # subclass through the exact-buffer gate.
    class LyingMeta(type):
        def __eq__(cls, other):
            return True

        __hash__ = type.__hash__

    class LyingBytes(bytes, metaclass=LyingMeta):
        pass

    class LyingBytearray(bytearray, metaclass=LyingMeta):
        pass

    for fn in (lambda: make_string(LyingBytes(b"ab")),
               lambda: make_string(LyingBytearray(b"ab")),
               lambda: concat({"bytes": LyingBytes(b"ab"),
                               "capacity": 0, "sso": True},
                              empty_sso()),
               lambda: concat(empty_sso(),
                              {"bytes": LyingBytearray(b"cd"),
                               "capacity": 0, "sso": True})):
        try:
            fn()
        except ValueError:
            continue
        raise AssertionError("lying-metaclass buffer subclass accepted")
    # Exact spellings still concatenate identically.
    result, path, _la, _ra = concat(make_string(bytearray(b"ab")),
                                    make_string(memoryview(b"cd")))
    assert (result["bytes"], path) == (b"abcd", "append")
