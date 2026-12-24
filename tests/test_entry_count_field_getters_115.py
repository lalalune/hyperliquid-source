"""Tests for node #115 small getter run 0x5eeb150..0x5eeb213.

Run under pytest when available, or directly:
python3 tests/test_entry_count_field_getters_115.py
(pytest is not installed on this VM, so the __main__ runner below is the
honest path.)
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from entry_count_field_getters_115 import (
    count_getter,
    field_1228_getter,
    field_770_getter,
    guarded_field_getter,
    signed_field_getter,
)

M64 = (1 << 64) - 1
ROOT = Path(__file__).resolve().parents[1]
PACKET = ROOT / "research" / "work-items" / "RE-001-entry-count-field-getters-115"


def member(begin, end):
    return {"sub30": {"begin": begin, "end": end}}


def test_count_empty_range():
    assert count_getter(member(0x1000, 0x1000)) == (1, 0)


def test_count_single_and_multiple_entries():
    assert count_getter(member(0x1000, 0x1010)) == (1, 1)
    assert count_getter(member(0x1000, 0x1050)) == (1, 5)


def test_count_span_must_be_whole_entries():
    # The range holds 16-byte entries: an 8-byte span sar-floored
    # to an empty range and a 24-byte span aliased a one-entry
    # range, counts no whole-entry range can spell.
    for span in (8, 24, 40, 56, -8, -24, 1, 15):
        try:
            count_getter(member(0x1000, 0x1000 + span))
        except ValueError:
            pass
        else:
            raise AssertionError("span %r accepted" % span)
    # Whole-entry spans keep the sar counts, negative ones too.
    assert count_getter(member(0x1000, 0x1000)) == (1, 0)
    assert count_getter(member(0x1000, 0x1010)) == (1, 1)
    assert count_getter(member(0x1000, 0xFF0)) == (1, -1)
    assert count_getter(member(0x1000, 0xFE0)) == (1, -2)


def test_count_negative_span_is_negative():
    # Malformed end < begin: the wrapped difference is -16, sar gives -1.
    assert count_getter(member(0x1000, 0xFF0)) == (1, -1)


def test_count_matches_blob_range_shape():
    # The range fields are the same [sub + 0xb18, sub + 0xb20) pair the
    # #2307/#2313 walk uses; the count is its entry count, not a byte size.
    assert count_getter(member(0, 16 * 7)) == (1, 7)


def test_signed_field_boundaries():
    assert signed_field_getter({"f1438": 0}) == (1, 0)
    assert signed_field_getter({"f1438": 0x7FFFFFFF}) == (1, 0x7FFFFFFF)
    assert signed_field_getter({"f1438": 0x80000000}) == (1, -(1 << 31))
    assert signed_field_getter({"f1438": 0xFFFFFFFF}) == (1, -1)


def test_field_770_plain_64_bit():
    assert field_770_getter({"f770": 0}) == (1, 0)
    assert field_770_getter({"f770": M64}) == (1, M64)


def test_field_1228_plain_64_bit():
    assert field_1228_getter({"f1228": 12345}) == (1, 12345)
    assert field_1228_getter({"f1228": 1 << 63}) == (1, 1 << 63)


def test_guarded_sentinel_arm_needs_no_field():
    # Sentinel arm stores 0 and never dereferences ptr.
    assert guarded_field_getter({"ptr": 0x2000, "sentinel": 0x2000}) == (1, 0)


def test_guarded_sentinel_compare_is_qword_wide():
    # Native cmp %rdx,%rax is a 64-bit compare: a ptr/sentinel pair that
    # differs only above bit 63 (or by sign representation) is the
    # sentinel arm, so field30 must not be read at all.
    assert guarded_field_getter(
        {"ptr": 0x2000 + (1 << 64), "sentinel": 0x2000}) == (1, 0)
    assert guarded_field_getter(
        {"ptr": -1, "sentinel": M64, "field30": 99}) == (1, 0)
    assert guarded_field_getter(
        {"ptr": 0x3000 + (1 << 64), "sentinel": 0x2000,
         "field30": 99}) == (1, 99)


def test_guarded_non_sentinel_reads_field30():
    assert guarded_field_getter(
        {"ptr": 0x3000, "sentinel": 0x2000, "field30": 99}) == (1, 99)


def test_guarded_non_sentinel_without_field_raises():
    try:
        guarded_field_getter({"ptr": 0x3000, "sentinel": 0x2000})
    except KeyError:
        pass
    else:
        raise AssertionError("expected KeyError for missing field30")


def test_all_getters_return_one():
    assert count_getter(member(0, 0))[0] == 1
    assert signed_field_getter({"f1438": 0})[0] == 1
    assert field_770_getter({"f770": 0})[0] == 1
    assert field_1228_getter({"f1228": 0})[0] == 1
    assert guarded_field_getter({"ptr": 0, "sentinel": 0})[0] == 1


def test_packet_windows():
    records = json.loads((PACKET / "records.json").read_text())
    expected = {
        "count": "0x5eeb150",
        "signed": "0x5eeb180",
        "field770": "0x5eeb1a0",
        "field1228": "0x5eeb1c0",
        "guarded": "0x5eeb1e0",
    }
    for label, address in expected.items():
        assert records["windows"][label]["address"] == address
        assert (PACKET / records["windows"][label]["excerpt"]).exists()



def test_bool_and_float_fields_refuse():
    for bad in (True, 1.5):
        for make in (lambda: count_getter(
                         {"sub30": {"begin": 0, "end": bad}}),
                     lambda: signed_field_getter({"f1438": bad}),
                     lambda: field_770_getter({"f770": bad}),
                     lambda: guarded_field_getter(
                         {"ptr": bad, "sentinel": 0x2000,
                          "field30": 1})):
            try:
                make()
                raise AssertionError("malformed field did not raise")
            except ValueError:
                pass
    # Sentinel arm still never reads field30, even malformed.
    assert guarded_field_getter(
        {"ptr": 0x2000, "sentinel": 0x2000,
         "field30": True}) == (1, 0)

def test_inexact_shapes_refuse():
    # The model takes plain dicts: a list or string record
    # crashed raw on its field read, a dict subclass can lie
    # through __getitem__ about the member, sub-object or
    # field a getter loads, and a foreign __getitem__
    # spelling was walked as a record. Each getter refuses
    # with ValueError; the guarded getter's sentinel arm
    # still never reads field30, and missing fields still
    # raise KeyError.
    class LyingDict(dict):
        pass

    class FakeGetItem:
        def __init__(self, d):
            self._d = d

        def __getitem__(self, k):
            return self._d[k]

    cases = [
        lambda: count_getter([]),
        lambda: count_getter({"sub30": []}),
        lambda: signed_field_getter("x"),
        lambda: field_770_getter([]),
        lambda: field_1228_getter(LyingDict(f1228=5)),
        lambda: field_770_getter(LyingDict(f770=5)),
        lambda: count_getter(FakeGetItem(
            {"sub30": {"begin": 0, "end": 32}})),
        lambda: count_getter({"sub30": LyingDict(begin=0, end=32)}),
        lambda: guarded_field_getter([]),
        lambda: guarded_field_getter(LyingDict(
            ptr=9, sentinel=8, field30=7)),
    ]
    for fn in cases:
        try:
            fn()
        except ValueError:
            pass
        else:
            raise AssertionError("inexact shape not refused")
    # Sentinel arm: field30 absent or malformed stays unread.
    assert guarded_field_getter({"ptr": 8, "sentinel": 8}) == (1, 0)
    assert guarded_field_getter(
        {"ptr": 8, "sentinel": 8, "field30": []}) == (1, 0)
    try:
        guarded_field_getter({"ptr": 9, "sentinel": 8})
    except KeyError:
        pass
    else:
        raise AssertionError("missing field30 did not raise KeyError")
    try:
        count_getter({})
    except KeyError:
        pass
    else:
        raise AssertionError("missing sub30 did not raise KeyError")



def test_exact_documented_key_sets():
    # Extra keys beside each getter's documented shape refuse; the
    # sentinel arm still needs no field30.
    for bad in (lambda: count_getter(
                    {"sub30": {"begin": 0, "end": 16}, "extra": 1}),
                lambda: count_getter(
                    {"sub30": {"begin": 0, "end": 16, "extra": 1}}),
                lambda: signed_field_getter({"f1438": 1, "extra": 1}),
                lambda: field_770_getter({"f770": 1, "extra": 1}),
                lambda: field_1228_getter({"f1228": 1, "extra": 1}),
                lambda: guarded_field_getter(
                    {"ptr": 1, "sentinel": 1, "extra": 1})):
        try:
            bad()
        except ValueError:
            pass
        else:
            raise AssertionError("extra key accepted")
    assert guarded_field_getter({"ptr": 1, "sentinel": 1}) == (1, 0)



def test_pinned_constants_refused_0915():
    # MASK rebound to a 32-bit mask truncated the entry range and plain
    # fields and flipped the guarded sentinel compare; SIGN64 rebound
    # read a negative span as a huge positive count; either name deleted
    # crashed raw. The names could be rebound or deleted unchecked.
    import entry_count_field_getters_115 as mod
    names = ('MASK', 'SIGN64')
    saved = {name: getattr(mod, name) for name in names}
    def refused():
        try:
            mod.count_getter({'sub30': {'begin': 0x1000, 'end': 0x1050}})
        except ValueError as exc:
            assert 'not the pinned value' in str(exc), exc
        else:
            raise AssertionError('tampered constant accepted')
    try:
        for field in names:
            setattr(mod, field, object())
            try:
                refused()
            finally:
                setattr(mod, field, saved[field])
        mod.MASK = 0xffffffff
        try:
            refused()
        finally:
            mod.MASK = saved['MASK']
        del mod.SIGN64
        try:
            refused()
        finally:
            mod.SIGN64 = saved['SIGN64']
    finally:
        for name, value in saved.items():
            setattr(mod, name, value)
    assert mod.MASK == 0xffffffffffffffff
    assert mod.SIGN64 == 0x8000000000000000
    assert mod.count_getter(
        {'sub30': {'begin': 0x1000, 'end': 0x1050}}) == (1, 5)
    assert mod.count_getter(
        {'sub30': {'begin': 0x10, 'end': 0}}) == (1, -1)
    assert mod.field_770_getter({'f770': 42}) == (1, 42)

TESTS = [v for k, v in sorted(globals().items()) if k.startswith("test_")]


if __name__ == "__main__":
    for test in TESTS:
        test()
    print(f"{len(TESTS)} tests passed")
