"""Tests for the node #115 string-field refresh model
(tools/string_field_refresh_54d10_115.py).

Runnable with pytest, or by invoking each test_* function directly.
"""


from tools.string_field_refresh_54d10_115 import refresh_string_field


def sso(data):
    return {"data": data, "heap": False, "capacity": None}


def heap(data, capacity):
    return {"data": data, "heap": True, "capacity": capacity}


def test_heap_produced_into_sso_dest_moves():
    dest, frees = refresh_string_field(sso(b"old"), heap(b"new-value", 32))
    assert dest == heap(b"new-value", 32)
    assert frees == []


def test_heap_produced_into_heap_dest_moves_and_frees_old():
    dest, frees = refresh_string_field(
        heap(b"old-value", 16), heap(b"new-value", 64))
    assert dest == heap(b"new-value", 64)
    assert frees == [("old", 17)]


def test_heap_produced_into_null_ptr_dest_moves_without_free():
    dest, frees = refresh_string_field(
        {"data": None, "heap": True, "capacity": 16},
        heap(b"new-value", 32))
    assert dest == heap(b"new-value", 32)
    assert frees == []


def test_sso_produced_into_sso_dest_copies():
    dest, frees = refresh_string_field(sso(b"old"), sso(b"new"))
    assert dest == sso(b"new")
    assert frees == []


def test_sso_produced_into_heap_dest_copies_and_keeps_capacity():
    dest, frees = refresh_string_field(heap(b"old-value", 48), sso(b"new"))
    assert dest == heap(b"new", 48)
    assert frees == []


def test_empty_sso_produced_copies_zero_bytes():
    dest, frees = refresh_string_field(sso(b"old"), sso(b""))
    assert dest == sso(b"")
    assert frees == []


def test_sso_produced_sizes_cover_copy_paths():
    # 1, 2, 4, 8 and 15 bytes exercise the copy loop's path shapes.
    for size in (1, 2, 4, 8, 15):
        data = bytes(range(size))
        dest, frees = refresh_string_field(sso(b"x" * size), sso(data))
        assert dest == sso(data)
        assert frees == []


def test_heap_produced_capacity_preserved():
    dest, frees = refresh_string_field(sso(b""), heap(b"v", 16))
    assert dest["capacity"] == 16
    assert frees == []


def test_copy_into_null_ptr_dest_is_rejected():
    # The precondition refuses with ValueError (a raw assert vanished under -O).
    try:
        refresh_string_field(
            {"data": None, "heap": True, "capacity": 16}, sso(b"new"))
    except ValueError as error:
        assert str(error) == "copy into null-pointer dest", error
    else:
        raise AssertionError("expected a precondition failure")


def test_oversize_sso_produced_is_rejected():
    # The precondition refuses with ValueError (a raw assert vanished under -O).
    try:
        refresh_string_field(sso(b"old"), sso(b"x" * 16))
    except ValueError as error:
        assert str(error) == "produced: short value over 15 bytes", error
    else:
        raise AssertionError("expected a precondition failure")


def test_capacities_read_at_qword_width():
    dest, frees = refresh_string_field(
        heap(b"old", (1 << 64) + 7), heap(b"v", (1 << 64) + 16))
    assert frees == [("old", 8)]
    assert dest["capacity"] == 16
    dest, frees = refresh_string_field(
        heap(b"old", -1), heap(b"v", 16))
    assert frees == [("old", 0)]


def test_non_bool_heap_and_non_bytes_data_are_rejected():
    for bad in ({"data": b"new", "heap": "yes", "capacity": 32},
                {"data": b"new", "heap": 1, "capacity": 32},
                {"data": "new", "heap": False, "capacity": None},
                {"data": bytearray(b"new"), "heap": False,
                 "capacity": None},
                {"data": [110, 101, 119], "heap": True, "capacity": 32}):
        try:
            refresh_string_field(sso(b"old"), bad)
        except ValueError:
            pass
        else:
            raise AssertionError("expected ValueError for %r" % (bad,))
    dest, frees = refresh_string_field(sso(b"old"), sso(b"new"))
    assert dest == sso(b"new") and frees == []


def test_heap_null_data_capacity_must_be_exact_qword():
    # A heap value's capacity is meaningful even with null data:
    # a bool/str/float/None capacity on a null-pointer heap dest
    # used to pass the shape check (capacity was only read when
    # data was present) and the move path freed nothing, so the
    # malformed dest refreshed as if it were the documented
    # triple. The same spellings on the produced side refuse too.
    class LyingInt(int):
        def __and__(self, other):
            return 999

    for bad_capacity in (None, True, "16", 16.0, LyingInt(16)):
        for dest, produced in (
                (heap(None, bad_capacity), heap(b"new", 32)),
                (sso(b"old"), heap(None, bad_capacity))):
            try:
                refresh_string_field(dest, produced)
            except ValueError:
                pass
            else:
                raise AssertionError(
                    "heap null-data capacity %r accepted"
                    % (bad_capacity,))
    dest, frees = refresh_string_field(
        heap(None, 16), heap(b"new-value", 32))
    assert dest == heap(b"new-value", 32) and frees == []


def test_lying_subclasses_refused():
    # A dest/produced dict subclass could spell the data, heap
    # form or capacity, and an int-subclass capacity could lie
    # through __and__ to invent the free/copy size.
    class LyingDict(dict):
        def __getitem__(self, key):
            return {"data": b"new", "heap": True,
                    "capacity": 32}[key]

    class LyingInt(int):
        def __and__(self, other):
            return 999

    for dest, produced in ((LyingDict(), heap(b"new", 32)),
                           (sso(b"old"), LyingDict()),
                           (heap(b"old", LyingInt(32)),
                            heap(b"new", 32)),
                           (sso(b"old"), heap(b"new", LyingInt(32)))):
        try:
            refresh_string_field(dest, produced)
        except ValueError:
            pass
        else:
            raise AssertionError(
                "lying dest/produced/capacity accepted")

def test_self_aliased_heap_refresh_refused_1845():
    # dest is produced on the heap arm recorded a sized delete
    # of the old buffer while the destination kept it live.
    aliased = heap(b"old-value", 32)
    try:
        refresh_string_field(aliased, aliased)
    except ValueError:
        pass
    else:
        raise AssertionError("self-aliased heap refresh accepted")
    # Arms that free nothing stay valid: a short self-copy and a
    # null-pointer heap self-refresh, as do distinct equal values.
    short = sso(b"same")
    dest, frees = refresh_string_field(short, short)
    assert dest == sso(b"same") and frees == []
    null_heap = heap(None, 32)
    dest, frees = refresh_string_field(null_heap, null_heap)
    assert dest == heap(None, 32) and frees == []
    dest, frees = refresh_string_field(
        heap(b"old-value", 32), heap(b"old-value", 32))
    assert dest == heap(b"old-value", 32) and frees == [("old", 33)]
