"""Model tests for node #115 routine 0x5d5ad20 (binary-search membership)."""
from tools.binary_search_membership_5ad20_115 import (
    lower_bound, present)


def _rec(data):
    return (data, len(data))


def test_empty_range_is_absent():
    assert present([], _rec(b"abc")) is False
    assert lower_bound([], _rec(b"abc")) == 0


def test_exact_record_is_present():
    records = [_rec(b"a"), _rec(b"ab"), _rec(b"b"), _rec(b"c")]
    assert present(records, _rec(b"ab")) is True
    assert present(records, _rec(b"c")) is True


def test_between_records_is_absent():
    records = [_rec(b"a"), _rec(b"c")]
    assert present(records, _rec(b"b")) is False
    assert lower_bound(records, _rec(b"b")) == 1


def test_outside_range_is_absent():
    records = [_rec(b"b"), _rec(b"c")]
    assert present(records, _rec(b"a")) is False
    assert present(records, _rec(b"d")) is False


def test_prefix_shorter_key_is_absent():
    records = [_rec(b"abc")]
    assert present(records, _rec(b"ab")) is False
    assert present(records, _rec(b"abcd")) is False


def test_duplicate_equal_records_are_present():
    records = [_rec(b"a"), _rec(b"b"), _rec(b"b"), _rec(b"c")]
    assert present(records, _rec(b"b")) is True
    assert lower_bound(records, _rec(b"b")) == 1  # first equal record


def test_length_field_truncates_buffer():
    records = [(b"abcXYZ", 3)]
    assert present(records, _rec(b"abc")) is True
    assert present(records, _rec(b"abcX")) is False


def test_length_outside_buffer_is_rejected():
    # Slicing alone would truncate (b"ab", 100) to b"ab" and report a
    # false exact match for the 2-byte key; a negative length would
    # likewise drop bytes from the end instead of failing.
    for record in [(b"ab", 100), (b"abc", -1), (b"ab", True)]:
        try:
            present([record], _rec(b"ab"))
        except ValueError:
            continue
        raise AssertionError(f"accepted out-of-buffer length: {record!r}")


def test_length_read_at_qword_width():
    # The +0x08 length is a qword: 2**64 + 2 reads as 2.
    records = [(b"abXYZ", (1 << 64) + 2)]
    assert present(records, _rec(b"ab")) is True
    assert present(records, (b"abXYZ", (1 << 64) + 3)) is False


def test_empty_key_and_empty_record():
    records = [_rec(b""), _rec(b"a")]
    assert present(records, _rec(b"")) is True
    assert present(records, _rec(b"a")) is True
    assert present([_rec(b"a")], _rec(b"")) is False


def test_halving_path_over_larger_range():
    records = [_rec(bytes([c])) for c in range(ord("a"), ord("z") + 1)]
    for c in range(ord("a"), ord("z") + 1):
        assert present(records, _rec(bytes([c]))) is True
    assert present(records, _rec(b"aa")) is False
    assert lower_bound(records, _rec(b"aa")) == 1


def test_empty_range_leaves_the_key_unread():
    # 0x5d5ad4f skips the first key load and 0x5d5ade2 skips the tail.
    assert lower_bound([], None) == 0
    assert present([], (b"x", True)) is False


def test_negative_or_noninteger_length_is_rejected():
    for bad in (-1, True, 1.0):
        for records, key in ([(b"abc", bad)], _rec(b"ab")), ([_rec(b"ab")], (b"abc", bad)):
            try:
                present(records, key)
            except ValueError:
                pass
            else:
                raise AssertionError(f"length {bad!r} was accepted")


def test_malformed_buffer_is_rejected_not_aliased():
    # bytes(2) is b"\x00\x00": an int buffer must not alias a
    # two-NUL record and report a false exact match, and a
    # str/None/list buffer must refuse with ValueError, not
    # TypeError. A malformed record shape refuses the same way.
    for record in [(2, 2), ("ab", 2), (None, 0), ([97, 98], 2),
                   b"ab", None, (b"ab",)]:
        try:
            present([record], _rec(b"\x00\x00"))
        except ValueError:
            continue
        raise AssertionError(f"accepted malformed record: {record!r}")



def test_exact_range_and_record_shapes():
    # A dict range is searched by integer key, a tuple range and
    # a list record unpack like the documented shapes; none is
    # the list of (buffer, length) pairs the routine walks.
    class LyingBytes(bytes):
        pass
    for fn in (lambda: present({0: _rec(b"a")}, _rec(b"a")),
               lambda: present((_rec(b"a"),), _rec(b"a")),
               lambda: present([[b"a", 1]], _rec(b"a")),
               lambda: present([(LyingBytes(b"a"), 1)], _rec(b"a")),
               lambda: lower_bound({0: _rec(b"a")}, _rec(b"a"))):
        try:
            fn()
        except ValueError:
            pass
        else:
            raise AssertionError("range/record shape not refused")
    assert present([], None) is False
    assert present([_rec(b"a")], _rec(b"a")) is True

def test_bytes_like_buffers_and_exact_length():
    class WideInt(int):
        pass

    for buffer in (bytearray(b"ab"), memoryview(b"ab")):
        assert present([(buffer, 2)], _rec(b"ab")) is True
    try:
        present([(b"ab", WideInt(2))], _rec(b"ab"))
    except ValueError:
        pass
    else:
        raise AssertionError("int-subclass length was accepted")

def test_strided_memoryview_buffer_refused():
    strided = memoryview(b"axbx")[::2]  # compacts to b"ab"
    for fn in (lambda: present([(strided, 2)], _rec(b"ab")),
               lambda: present([_rec(b"ab")], (strided, 2))):
        try:
            fn()
        except ValueError:
            pass
        else:
            raise AssertionError("strided memoryview accepted")
    assert present([(memoryview(b"ab"), 2)], _rec(b"ab")) is True

def test_multidimensional_memoryview_buffer_refused():
    # A 2-D cast view is C-contiguous, so it slipped past the
    # strided check and bytes() flattened it into b"ab\x00\x00",
    # a record buffer nobody supplied flat; a 0-d view likewise.
    two_d = memoryview(b"ab\x00\x00").cast("B", [2, 2])
    zero_d = memoryview(b"a").cast("B", [])
    for view, length in ((two_d, 4), (zero_d, 1)):
        for fn in (lambda: present([(view, length)], _rec(b"ab")),
                   lambda: present([_rec(b"ab")], (view, length))):
            try:
                fn()
            except ValueError:
                pass
            else:
                raise AssertionError("multi-dimensional view accepted")
    assert present([(memoryview(b"ab"), 2)], _rec(b"ab")) is True


def test_tampered_clamp_constants_refused_1915():
    # INT_MAX rebound to -2 made the tail clamp report a
    # shorter key as not less than its candidate: a false
    # exact match. A deleted constant crashed raw instead.
    from tools import binary_search_membership_5ad20_115 as subject
    saved = (subject.INT_MAX, subject.INT_MIN)
    try:
        subject.INT_MAX = -2
        try:
            present([_rec(b"ab")], _rec(b"a"))
        except ValueError:
            pass
        else:
            raise AssertionError("tampered INT_MAX accepted")
        subject.INT_MAX = saved[0]
        del subject.INT_MIN
        try:
            present([_rec(b"ab")], _rec(b"a"))
        except ValueError:
            pass
        else:
            raise AssertionError("deleted INT_MIN accepted")
    finally:
        subject.INT_MAX, subject.INT_MIN = saved
    assert present([_rec(b"ab")], _rec(b"a")) is False
    assert present([_rec(b"ab")], _rec(b"ab")) is True
