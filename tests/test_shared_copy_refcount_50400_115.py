"""Tests for the node #115 routine 0x5d50400 model (RE-001 shared copy).

Run directly (pytest is not installed on this VM):
    python3 -c "import importlib.util; ..."
or through the packet's verify.py, which runs every test_* function here.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from shared_copy_refcount_50400_115 import (  # noqa: E402
    copy_shared, copy_shared_by_address, make_source)

BASE = bytes(range(16))
ALT = bytes(range(0x20, 0x30))


def test_null_selector_copies_base_and_skips_null_control():
    dest, ops = copy_shared(make_source(BASE, ALT, None), None, True)
    assert dest == BASE
    assert ops == [("copy", "base")]


def test_zero_selector_byte_copies_base():
    dest, ops = copy_shared(make_source(BASE, ALT, 0), None, False)
    assert dest == BASE
    assert ops == [("copy", "base")]


def test_nonzero_selector_byte_copies_alt():
    dest, ops = copy_shared(make_source(BASE, ALT, 1), None, True)
    assert dest == ALT
    assert ops == [("copy", "alt")]


def test_flag_nonzero_uses_plain_add():
    control = {"count": 41, "other": 7}
    dest, ops = copy_shared(make_source(BASE, ALT, None), control, True)
    assert dest == BASE
    assert ops == [("copy", "base"), ("add", control, 42)]
    assert control == {"count": 42, "other": 7}


def test_flag_zero_uses_locked_add():
    control = {"count": 41, "other": 7}
    dest, ops = copy_shared(make_source(BASE, ALT, 0), control, False)
    assert ops == [("copy", "base"), ("lock_add", control, 42)]
    assert control["count"] == 42
    assert control["other"] == 7


def test_alt_path_still_increments_control():
    control = {"count": 0}
    dest, ops = copy_shared(make_source(BASE, ALT, 9), control, False)
    assert dest == ALT
    assert ops == [("copy", "alt"), ("lock_add", control, 1)]


def test_alt_path_with_null_control_returns_without_increment():
    dest, ops = copy_shared(make_source(BASE, ALT, 1), None, False)
    assert dest == ALT
    assert ops == [("copy", "alt")]


def test_count_wraps_modulo_2_to_32():
    control = {"count": 0xFFFFFFFF}
    _, ops = copy_shared(make_source(BASE, ALT, None), control, True)
    assert ops[1] == ("add", control, 0)
    assert control["count"] == 0


def test_copy_is_exactly_16_bytes_and_source_unchanged():
    source = make_source(BASE, ALT, 1)
    dest, _ = copy_shared(source, None, True)
    assert len(dest) == 16
    assert dest == ALT
    assert source["base"] == BASE
    assert source["alt"] == ALT


def test_increment_touches_only_the_plus_8_slot():
    control = {"count": 5, "head": 11, "tail": 13}
    copy_shared(make_source(BASE, ALT, None), control, True)
    assert control == {"count": 6, "head": 11, "tail": 13}


def _assert_value_error(fn):
    try:
        fn()
    except ValueError:
        return
    raise AssertionError("expected ValueError")


def test_record_must_be_exactly_16_bytes():
    # The routine copies exactly 16 bytes; a shorter/longer record (or an
    # int, which bytes() would expand to zero bytes) must not silently
    # produce a copy of the wrong length.
    _assert_value_error(lambda: make_source(b"abc", ALT, None))
    _assert_value_error(lambda: make_source(bytes(32), ALT, None))
    _assert_value_error(lambda: make_source(16, ALT, None))
    _assert_value_error(lambda: make_source(BASE, b"short", 1))
    _assert_value_error(lambda: copy_shared(
        {"base": b"abc", "alt": ALT, "selector": None}, None, True))


def test_selector_byte_read_at_native_width():
    # byte_68 is the byte at selector + 0x68, read at byte width:
    # 0x100 reads as 0 (base record), -1 as 0xff (alt record).
    dest, ops = copy_shared(make_source(BASE, ALT, 0x100), None, True)
    assert dest == BASE
    assert ops == [("copy", "base")]
    dest, ops = copy_shared(make_source(BASE, ALT, -1), None, True)
    assert dest == ALT
    assert ops == [("copy", "alt")]
    dest, _ = copy_shared(
        {"base": BASE, "alt": ALT, "selector": {"byte_68": 0x101}},
        None, True)
    assert dest == ALT
    _assert_value_error(lambda: make_source(BASE, ALT, True))


def test_count_read_at_native_dword_width():
    # The +0x08 slot is a dword, read at dword width.
    for wide, expected in ((-1, 0), (1 << 32, 1), ((1 << 32) + 41, 42)):
        control = {"count": wide}
        _, ops = copy_shared(make_source(BASE, ALT, None), control, True)
        assert ops[1] == ("add", control, expected)
        assert control["count"] == expected
    # Fractional/boolean counts are still refused.
    for bad in (1.5, True):
        control = {"count": bad}
        _assert_value_error(lambda c=control: copy_shared(
            make_source(BASE, ALT, None), c, True))
        assert control["count"] == bad


def test_copied_second_qword_selects_the_increment_target():
    a, b = 0x100, 0x100000100
    first = b"abcdefgh" + a.to_bytes(8, "little")
    second = b"ABCDEFGH" + b.to_bytes(8, "little")
    controls = {a: {"count": 71}, b: {"count": -1}}
    dest, ops = copy_shared_by_address(make_source(first, second, 257), controls, 256)
    assert dest == second and ops == [("copy", "alt"), ("lock_add", controls[b], 0)]
    assert controls == {a: {"count": 71}, b: {"count": 0}}
    dest, ops = copy_shared_by_address(make_source(first, second, 256), controls, -1)
    assert dest == first and ops == [("copy", "base"), ("add", controls[a], 72)]
    assert controls == {a: {"count": 72}, b: {"count": 0}}


def test_null_after_copy_skips_flag_and_lookup_on_both_paths():
    null = bytes([255]) * 8 + bytes(8)
    for selector, kind in ((None, "base"), ({"byte_68": -1}, "alt")):
        source = {"selector": selector, kind: null}
        assert copy_shared_by_address(source, {}, None) == (null, [("copy", kind)])


def test_nonzero_address_needs_mapped_control():
    base = bytes(8) + (1 << 63).to_bytes(8, "little")
    try:
        copy_shared_by_address({"selector": None, "base": base}, {}, 1)
    except KeyError as exc:
        assert exc.args == (1 << 63,)
        return
    raise AssertionError("unmapped control accepted")


def test_native_width_exactness_2300():
    from array import array
    # Records are raw byte buffers: a memoryview over 8 u16 elements
    # is the 16-byte record, measured in bytes not elements.
    words = array("H", range(8))
    dest, ops = copy_shared(
        {"base": memoryview(words), "alt": ALT, "selector": None},
        None, True)
    assert dest == words.tobytes() and ops == [("copy", "base")]
    _assert_value_error(lambda: copy_shared(
        {"base": list(BASE), "alt": ALT, "selector": None}, None, True))
    # The unselected record is never read, in make_source or copy.
    dest, _ = copy_shared(make_source(BASE, b"short", None), None, True)
    assert dest == BASE
    dest, _ = copy_shared(make_source(b"short", ALT, 1), None, True)
    assert dest == ALT
    # The flag byte: wide reads at byte width, float/str refuse with
    # the control untouched; a null control never reads the flag.
    control = {"count": 41}
    _, ops = copy_shared(make_source(BASE, ALT, None), control, 256)
    assert ops[1][0] == "lock_add" and control["count"] == 42
    for bad in (1.0, "yes", None):
        control = {"count": 41}
        _assert_value_error(lambda b=bad, c=control: copy_shared(
            make_source(BASE, ALT, None), c, b))
        assert control["count"] == 41
    dest, _ = copy_shared(make_source(BASE, ALT, None), None, "unread")
    assert dest == BASE


def test_exact_source_selector_control_and_record_shapes():
    class LyingDict(dict):
        pass

    class LyingBytes(bytes):
        pass

    good = {"base": BASE, "alt": ALT, "selector": None}
    for bad_source in (LyingDict(good), [BASE, ALT, None], "source"):
        _assert_value_error(
            lambda s=bad_source: copy_shared(s, None, True))
    _assert_value_error(lambda: copy_shared(
        {"base": BASE, "alt": ALT,
         "selector": LyingDict(byte_68=1)}, None, True))
    _assert_value_error(lambda: copy_shared(
        {"base": LyingBytes(BASE), "alt": ALT, "selector": None},
        None, True))
    _assert_value_error(lambda: make_source(LyingBytes(BASE), ALT, None))
    for bad_control in (LyingDict(count=41), [41], "control"):
        _assert_value_error(
            lambda c=bad_control: copy_shared(good, c, True))
    # The address mapping needs the exact integer address key:
    # True/1.0 hash-equal address 1 without being it.
    one = bytes(8) + (1).to_bytes(8, "little")
    source = {"base": one, "alt": ALT, "selector": None}
    for bad_controls in ({True: {"count": 1}}, {1.0: {"count": 1}},
                         LyingDict({1: {"count": 1}})):
        try:
            copy_shared_by_address(source, bad_controls, 1)
        except (KeyError, ValueError):
            pass
        else:
            raise AssertionError("malformed controls accepted")
    # A null control / null copied pointer still reads neither
    # the flag nor the mapping, exactly as pinned.
    dest, _ = copy_shared(good, None, "unread")
    assert dest == BASE


def test_strided_memoryview_record_refused():
    # bytes() would compact every other byte into a 16-byte
    # record that exists nowhere contiguously in the buffer.
    strided = memoryview(b"X".join(bytes([i]) for i in range(16))
                         + b"X")[::2]
    _assert_value_error(lambda: make_source(strided, ALT, None))
    _assert_value_error(lambda: make_source(BASE, strided, 1))
    assert make_source(memoryview(BASE), ALT, None)["base"] == BASE


def test_multi_dimensional_memoryview_record_refused():
    # A 4x4 cast is C-contiguous, so it slipped past the
    # strided check and bytes() flattened it into the
    # 16-byte record nobody stored flat.
    flat = memoryview(BASE).cast("B", [4, 4])
    _assert_value_error(lambda: make_source(flat, ALT, None))
    _assert_value_error(lambda: make_source(BASE, flat, 1))
    # The unselected record stays unread, flat or not.
    assert make_source(BASE, flat, None)["base"] == BASE
    assert make_source(memoryview(BASE), ALT, None)["base"] == BASE


def test_metaclass_lying_record_refused():
    # Membership (type(x) in (bytes, bytearray, memoryview))
    # compares with ==, so a metaclass __eq__ that always answers
    # True let a non-buffer class spell the 16-byte record via
    # __bytes__. Exact identity must refuse it on both the
    # make_source and copy paths, while exact bytes/bytearray/
    # memoryview records are unchanged.
    class LyingMeta(type):
        def __eq__(cls, other):
            return True

        def __hash__(cls):
            return type.__hash__(cls)

    class Lying(metaclass=LyingMeta):
        def __bytes__(self):
            return BASE

    _assert_value_error(lambda: make_source(Lying(), ALT, None))
    _assert_value_error(lambda: make_source(BASE, Lying(), 1))
    _assert_value_error(lambda: copy_shared(
        {"base": Lying(), "alt": ALT, "selector": None}, None, True))
    for record in (BASE, bytearray(BASE), memoryview(BASE)):
        dest, ops = copy_shared(
            {"base": record, "alt": ALT, "selector": None}, None, True)
        assert dest == BASE and ops == [("copy", "base")]


def test_zero_selector_and_control_qwords():
    # 0x5d5040b / 0x5d50421: test %rdx,%rdx; je treats 0 / 2**64 as null.
    for zero_ptr in (0, 1 << 64):
        src = {"base": BASE, "alt": ALT, "selector": zero_ptr}
        dest, ops = copy_shared(src, zero_ptr, True)
        assert dest == BASE and ops == [("copy", "base")], (dest, ops)
    _assert_value_error(lambda: copy_shared({"base": BASE, "alt": ALT, "selector": 1}, None, True))
    _assert_value_error(lambda: copy_shared({"base": BASE, "alt": ALT, "selector": None}, 1, True))
