"""Model tests for node #115 routine 0x5d5ae50 (record string-vector
triple destructor)."""
from tools.record_string_vector_triple_5ae50_115 import destroy


def _vec(elems, begin, cap):
    return {"elems": elems, "begin": begin, "cap": cap}


def _rec(v50, v38, v08):
    return {"v50": v50, "v38": v38, "v08": v08}


def _empty_vec():
    return _vec([], None, None)


def test_null_empty_holder_returns_nothing():
    holder = {"records": [], "begin": None, "cap": None}
    assert destroy(holder) == []


def test_empty_holder_with_buffer_frees_span():
    holder = {"records": [], "begin": 100, "cap": 900}
    assert destroy(holder) == [("free_span", 800)]


def test_single_record_sso_only_frees_spans_only():
    rec = _rec(_vec([(True, 0), (True, 0)], 1000, 2000),
               _vec([(True, 0)], 3000, 4000),
               _vec([], 5000, 5000))
    holder = {"records": [rec], "begin": 100, "cap": 900}
    assert destroy(holder) == [("free_span", 1000), ("free_span", 1000),
                               ("free_span", 0), ("free_span", 800)]


def test_heap_strings_freed_capacity_plus_one_in_order():
    rec = _rec(_vec([(False, 10)], 1000, 2000),
               _vec([(True, 0), (False, 4)], 3000, 4000),
               _vec([(False, 0)], 5000, 6000))
    holder = {"records": [rec], "begin": 100, "cap": 900}
    assert destroy(holder) == [("free", 11), ("free_span", 1000),
                               ("free", 5), ("free_span", 1000),
                               ("free", 1), ("free_span", 1000),
                               ("free_span", 800)]


def test_null_vector_buffers_free_nothing_for_that_vector():
    rec = _rec(_empty_vec(),
               _vec([(False, 7)], 3000, 4000),
               _empty_vec())
    holder = {"records": [rec], "begin": 100, "cap": 100}
    assert destroy(holder) == [("free", 8), ("free_span", 1000),
                               ("free_span", 0)]


def test_multiple_records_in_order():
    rec1 = _rec(_vec([(False, 1)], 1000, 1100),
                _empty_vec(), _empty_vec())
    rec2 = _rec(_empty_vec(),
                _vec([(False, 2)], 2000, 2100),
                _empty_vec())
    holder = {"records": [rec1, rec2], "begin": 100, "cap": 300}
    assert destroy(holder) == [("free", 2), ("free_span", 100),
                               ("free", 3), ("free_span", 100),
                               ("free_span", 200)]


def test_capacities_and_spans_read_at_native_qword_width():
    rec = _rec(_vec([(False, (1 << 64) + 7), (False, -1), (True, "junk")],
                    (1 << 64) + 1000, (1 << 64) + 2000),
               _empty_vec(), _empty_vec())
    holder = {"records": [rec], "begin": 100, "cap": (1 << 64) + 900}
    assert destroy(holder) == [("free", 8), ("free", 0),
                               ("free_span", 1000), ("free_span", 800)]
    for bad in ({"records": [], "begin": True, "cap": 900},
                {"records": [], "begin": 100, "cap": True},
                {"records": [_rec(_vec([(False, True)], 1000, 2000),
                                  _empty_vec(), _empty_vec())],
                 "begin": 100, "cap": 900}):
        try:
            destroy(bad)
        except ValueError:
            continue
        raise AssertionError("accepted %r" % (bad,))


def test_inconsistent_holder_raises():
    holder = {"records": [_rec(_empty_vec(), _empty_vec(), _empty_vec())],
              "begin": None, "cap": None}
    try:
        destroy(holder)
    except ValueError:
        return
    raise AssertionError("expected ValueError")


def test_inconsistent_vector_raises():
    rec = _rec(_vec([(False, 1)], None, None),
               _empty_vec(), _empty_vec())
    holder = {"records": [rec], "begin": 100, "cap": 300}
    try:
        destroy(holder)
    except ValueError:
        return
    raise AssertionError("expected ValueError")


def test_wide_capacity_and_spans_read_at_qword_width():
    rec = _rec(_vec([(False, 2 ** 64 + 5)], 1000, 2 ** 64 + 2000),
               _empty_vec(), _empty_vec())
    holder = {"records": [rec], "begin": 2 ** 64 + 100, "cap": 900}
    assert destroy(holder) == [("free", 6), ("free_span", 1000),
                               ("free_span", 800)]

def test_max_capacity_wraps_delete_size_to_zero():
    rec = _rec(_empty_vec(), _empty_vec(),
               _vec([(False, 0xFFFFFFFFFFFFFFFF)], 5000, 6000))
    holder = {"records": [rec], "begin": 100, "cap": 900}
    assert destroy(holder) == [("free", 0), ("free_span", 1000),
                               ("free_span", 800)]

def test_short_form_capacity_stays_unread():
    rec = _rec(_vec([(True, "bogus")], 1000, 2000),
               _empty_vec(), _empty_vec())
    holder = {"records": [rec], "begin": 100, "cap": 100}
    assert destroy(holder) == [("free_span", 1000),
                               ("free_span", 0)]

def test_bool_capacity_and_begin_raise():
    rec = _rec(_vec([(False, True)], 1000, 2000),
               _empty_vec(), _empty_vec())
    holder = {"records": [rec], "begin": 100, "cap": 900}
    try:
        destroy(holder)
    except ValueError:
        pass
    else:
        raise AssertionError("bool heap capacity accepted")
    try:
        destroy({"records": [], "begin": True, "cap": 900})
    except ValueError:
        pass
    else:
        raise AssertionError("bool holder begin accepted")


def test_null_qword_skips_capacity_end_at_all_four_tests():
    for null in (None, 0, 1 << 64):
        assert destroy({"records": [], "begin": null}) == []
        empty = {"elems": [], "begin": null}
        rec = _rec(empty, empty, empty)
        assert destroy({"records": [rec], "begin": 1, "cap": 0}) == [
            ("free_span", (1 << 64) - 1)]


def test_exact_shapes_and_validate_before_events():
    class DictSub(dict):
        pass

    class ListSub(list):
        pass

    good_rec = _rec(_vec([(False, 1)], 1000, 1100),
                    _empty_vec(), _empty_vec())
    bad_holders = [
        DictSub(records=[], begin=None, cap=None),
        {"records": (good_rec,), "begin": 100, "cap": 300},
        {"records": {id(good_rec): good_rec}, "begin": 100, "cap": 300},
        {"records": {}, "begin": None},
        {"records": ListSub(), "begin": None},
        {"begin": None},
        {"records": [_rec(_vec({(False, 1): 1}, 1000, 1100),
                           _empty_vec(), _empty_vec())],
         "begin": 100, "cap": 300},
        {"records": [_rec(_vec(iter([(False, 1)]), 1000, 1100),
                           _empty_vec(), _empty_vec())],
         "begin": 100, "cap": 300},
        {"records": [_rec(_vec([[False, 1]], 1000, 1100),
                           _empty_vec(), _empty_vec())],
         "begin": 100, "cap": 300},
        {"records": [_rec(_vec([(1, 1)], 1000, 1100),
                           _empty_vec(), _empty_vec())],
         "begin": 100, "cap": 300},
        {"records": [_rec(_vec([(0, 1)], 1000, 1100),
                           _empty_vec(), _empty_vec())],
         "begin": 100, "cap": 300},
        {"records": [_rec({"elems": {}, "begin": None},
                           _empty_vec(), _empty_vec())],
         "begin": 100, "cap": 300},
    ]
    for bad in bad_holders:
        events = [("sentinel",)]
        try:
            destroy(bad, events)
        except ValueError:
            assert events == [("sentinel",)]
            continue
        raise AssertionError("accepted %r" % (bad,))
    # A malformed later record (or a missing holder cap) leaves a
    # caller-supplied event list untouched.
    late_bad = _rec(_vec([(False, True)], 1000, 1100),
                    _empty_vec(), _empty_vec())
    for bad in ({"records": [good_rec, late_bad], "begin": 100, "cap": 300},
                {"records": [good_rec], "begin": 100}):
        events = [("sentinel",)]
        try:
            destroy(bad, events)
        except ValueError:
            assert events == [("sentinel",)]
        else:
            raise AssertionError("accepted %r" % (bad,))
    try:
        destroy({"records": [], "begin": None}, events=())
    except ValueError:
        pass
    else:
        raise AssertionError("tuple events accepted")
    # Valid walk still extends the caller's list in place, and the
    # pinned unread arms stay unread.
    events = [("sentinel",)]
    holder = {"records": [_rec(_vec([(True, "bogus")], 1000, 1100),
                                {"elems": [], "begin": 1 << 64},
                                _empty_vec())],
              "begin": 100, "cap": 300}
    assert destroy(holder, events) is events
    assert events == [("sentinel",), ("free_span", 100),
                      ("free_span", 200)]


def test_exact_documented_key_sets():
    # Extra keys beside the documented holder/record/vector shapes
    # refuse before any event is appended; the pinned unread arms
    # (short-form capacity, null-begin cap) stay unread above.
    good = _rec(_vec([(False, 1)], 1000, 1100),
                _empty_vec(), _empty_vec())
    bad_vec = _vec([], None, None)
    bad_vec["extra"] = 1
    bad_rec = _rec(_empty_vec(), _empty_vec(), _empty_vec())
    bad_rec["extra"] = 1
    for bad in ({"records": [], "begin": None, "cap": None,
                 "extra": 1},
                {"records": [bad_rec], "begin": 100, "cap": 300},
                {"records": [_rec(bad_vec, _empty_vec(),
                                   _empty_vec())],
                 "begin": 100, "cap": 300}):
        events = [("sentinel",)]
        try:
            destroy(bad, events)
        except ValueError:
            assert events == [("sentinel",)]
        else:
            raise AssertionError("extra key accepted: %r" % (bad,))
    assert destroy({"records": [good], "begin": 100,
                    "cap": 300}) == [("free", 2),
                                      ("free_span", 100),
                                      ("free_span", 200)]
