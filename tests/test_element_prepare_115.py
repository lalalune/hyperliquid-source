"""Tests for tools/element_prepare_115.py (node #115 element prepare).

Runs under pytest when available, and under plain python3 via the
``__main__`` runner below (this VM has no pytest installed).
"""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from element_prepare_115 import count_total, element_prepare  # noqa: E402

PACKET = Path(__file__).resolve().parents[1] / "research" / "work-items" / "RE-001-element-prepare-115"


def make_holder():
    return {"counter": 0, "ready": 0}


def make_element(name):
    return {"name": name}


def run(collection):
    holder = make_holder()
    seen = []

    def prepare(element):
        seen.append(element["name"])

    log = element_prepare(holder, collection, prepare)
    return holder, seen, log


def test_empty_total_sets_ready_and_releases_guard():
    holder, seen, log = run({"field_0x00": 0, "first": [], "second": []})
    assert seen == []
    assert holder == {"counter": 0, "ready": 1}
    assert log == [("acquire", 9), ("release",)]


def test_first_array_only():
    elements = [make_element("a"), make_element("b")]
    holder, seen, log = run(
        {"field_0x00": 2, "first": elements, "second": []})
    assert seen == ["a", "b"]
    assert holder["counter"] == 2 and holder["ready"] == 1
    assert all(e["zeroed_0xa88"] for e in elements)


def test_second_array_run_past_index_seven():
    # field_0x00 == 8 plus a 3-long second array: total 11, indices
    # 0..7 from the first array, 8..10 from the second array.
    first = [make_element("f%d" % i) for i in range(8)]
    second = [make_element("s%d" % i) for i in range(3)]
    holder, seen, log = run(
        {"field_0x00": 8, "first": first, "second": second})
    assert seen == ["f%d" % i for i in range(8)] + ["s0", "s1", "s2"]
    assert holder["counter"] == 11


def test_index_eight_boundary():
    first = [make_element("f%d" % i) for i in range(8)]
    second = [make_element("s0")]
    holder, seen, log = run(
        {"field_0x00": 8, "first": first, "second": second})
    assert seen[-1] == "s0"
    assert len(seen) == 9


def test_call_order_and_counter():
    first = [make_element("x"), make_element("y"), make_element("z")]
    holder, seen, log = run(
        {"field_0x00": 3, "first": first, "second": []})
    assert seen == ["x", "y", "z"]
    assert holder["counter"] == 3


def test_counter_wraps_32_bit():
    holder = {"counter": 0xFFFFFFFF, "ready": 0}
    element = make_element("only")
    element_prepare(holder,
                    {"field_0x00": 1, "first": [element], "second": []},
                    lambda e: None)
    assert holder["counter"] == 0


def test_negative_total_raises():
    # field_0x00 == 0 with an empty second array is total 0 (fine);
    # a negative total needs a field that wraps below zero: use the
    # 64-bit two's-complement form of -1 with an empty second array.
    try:
        run({"field_0x00": (1 << 64) - 1, "first": [], "second": []})
    except ValueError:
        pass
    else:
        raise AssertionError("negative total did not raise")


def test_short_second_array_raises_before_any_prepare():
    # field 10 plus one second-array element is total 11, which
    # needs three second-array elements; only one is supplied, so
    # nothing may be zeroed, prepared or counted.
    first = [make_element("f%d" % i) for i in range(8)]
    second = [make_element("s0")]
    holder = make_holder()
    seen = []
    try:
        element_prepare(holder,
                        {"field_0x00": 10, "first": first,
                         "second": second},
                        lambda e: seen.append(e["name"]))
    except IndexError:
        pass
    else:
        raise AssertionError("short second array did not raise")
    assert seen == []
    assert holder == {"counter": 0, "ready": 0}
    assert not any("zeroed_0xa88" in e for e in first + second)


def test_short_first_array_raises_before_any_prepare():
    elements = [make_element("only")]
    holder = make_holder()
    seen = []
    try:
        element_prepare(holder,
                        {"field_0x00": 2, "first": elements,
                         "second": []},
                        lambda e: seen.append(e["name"]))
    except IndexError:
        pass
    else:
        raise AssertionError("short first array did not raise")
    assert seen == [] and holder == {"counter": 0, "ready": 0}
    assert "zeroed_0xa88" not in elements[0]


def test_callback_replaces_arrays_but_count_stays_fixed():
    original = [make_element(str(i)) for i in range(8)]
    replacement = [make_element("new%d" % i) for i in range(8)]
    other = [make_element("tail"), make_element("extra")]
    collection = {"field_0x00": 8, "first": original, "second": [make_element("old")]}
    seen = []

    def prepare(element):
        seen.append(element["name"])
        if len(seen) == 1:
            collection.update(field_0x00=0, first=replacement)
        if len(seen) == 8:
            collection["second"] = other

    holder = make_holder()
    element_prepare(holder, collection, prepare)
    assert seen == ["0"] + ["new%d" % i for i in range(1, 8)] + ["tail"]
    assert "zeroed_0xa88" not in original[1] and "zeroed_0xa88" not in other[1]
    assert holder == {"counter": 9, "ready": 1}


def test_unwind_after_zero_store_skips_increment_and_ready():
    elements = [make_element(i) for i in range(3)]
    guard = []
    error = RuntimeError("prepare failed")
    holder = {"counter": 0xffffffff, "ready": 7}

    def prepare(element):
        assert element["zeroed_0xa88"] and guard == [("acquire", 9)]
        if element["name"] == 1:
            raise error

    try:
        element_prepare(holder, {"field_0x00": 3, "first": elements, "second": []},
                        prepare, guard_log=guard)
    except RuntimeError as raised:
        assert raised is error
    else:
        raise AssertionError("the original exception must propagate")
    assert guard == [("acquire", 9), ("release",)]
    assert holder == {"counter": 0, "ready": 7}
    assert "zeroed_0xa88" not in elements[2]


def test_zero_total_does_not_read_counter_or_first_array():
    holder = {}
    guard = []
    result = element_prepare(holder, {"field_0x00": 1 << 64, "second": []},
                             None, guard_log=guard)
    assert result is guard and guard == [("acquire", 9), ("release",)]
    assert holder == {"ready": 1}


def test_element_cleanup_table():
    from freeze_snapshot_115 import TARGET, SHA256, read_va
    from hashlib import sha256
    from struct import unpack_from

    data = TARGET.read_bytes()
    assert sha256(data).hexdigest() == SHA256
    # PC-relative initial location and LSDA references in the two FDEs.
    for fde, start, size, table in ((0x13ecdac, 0x5f13310, 202, 0x414caa),
                                    (0x13ecdf4, 0x5f132e6, 37, 0x414cb7)):
        frame = read_va(data, fde, 21)
        pc, extent, augmentation, target = unpack_from("<iIBi", frame, 8)
        assert (fde + 8 + pc, extent, augmentation) == (start, size, 4)
        assert fde + 17 + target == table
    # Exception table with ULEB128 offsets relative to 0x5f13310.
    # Acquire has no landing pad. The prepare call at +0x6c uses +0xbe.
    assert read_va(data, 0x414caa, 13) == bytes.fromhex("ffff0109 33050000 6c05be0100")
    assert read_va(data, 0x414cb7, 8) == bytes.fromhex("ffff0104 1b050000")


def test_count_formula():
    assert count_total({"field_0x00": 8, "first": [], "second": [1, 2]}) == 10
    assert count_total({"field_0x00": 0, "first": [], "second": []}) == 0


def test_packet_records():
    records = json.loads((PACKET / "records.json").read_text())
    assert records["task"] == "RE-001"
    assert records["windows"][0]["start"] == "0x5f13310"
    assert records["windows"][0]["end"] == "0x5f133da"
    assert records["census"]["direct_calls_to_0x5f13310"] == 2
    assert records["call_sites"][2]["sites"] == ["0x5f1337c"]
    assert records["collection"]["count_rule"].startswith("total = ")



def test_bool_and_float_field_and_counter_refuse():
    for bad in (True, 1.5):
        try:
            count_total({"field_0x00": bad, "first": [],
                         "second": []})
            raise AssertionError("malformed field did not raise")
        except ValueError:
            pass
    # Callback mutating the counter to a bool refuses at the
    # increment store; guard is still released.
    holder = make_holder()
    log = []

    def prepare(element):
        holder["counter"] = True

    try:
        element_prepare(
            holder,
            {"field_0x00": 1, "first": [make_element("a")],
             "second": []},
            prepare, guard_log=log)
        raise AssertionError("mutated counter did not raise")
    except ValueError:
        pass
    assert log == [("acquire", 9), ("release",)]

def test_subclass_counter_and_bad_prepare_refuse_before_zeroing():
    # An int-subclass counter passed the isinstance pre-check but
    # the loop's exact-int store refused it after the first
    # element was zeroed and prepare had run. Both it and a
    # non-callable prepare must refuse before any element lands
    # and before the guard is acquired.
    class Spelling(int):
        pass

    for holder, prepare in (
            ({"counter": Spelling(0), "ready": 0}, lambda e: None),
            (make_holder(), None)):
        element = make_element("a")
        log = []
        calls = []
        cb = prepare if prepare is None else (
            lambda e: calls.append(e["name"]))
        try:
            element_prepare(
                holder,
                {"field_0x00": 1, "first": [element], "second": []},
                cb, guard_log=log)
            raise AssertionError("bad counter/prepare did not raise")
        except ValueError:
            pass
        assert "zeroed_0xa88" not in element
        assert calls == [] and log == []
        assert holder["ready"] == 0


def test_exact_shapes_refuse_before_guard():
    class SubDict(dict):
        pass
    element = make_element("a")
    collection = {"field_0x00": 1, "first": [element], "second": []}
    cases = [
        (SubDict(counter=0, ready=0), collection, []),
        (make_holder(), SubDict(collection), []),
        (make_holder(),
         {"field_0x00": 1, "first": "a", "second": []}, []),
        (make_holder(),
         {"field_0x00": 1, "first": [element], "second": ()}, []),
        (make_holder(),
         {"field_0x00": 2, "first": [element, ["not-a-dict"]],
          "second": []}, []),
        (make_holder(), collection, ()),
    ]
    for holder, coll, log in cases:
        calls = []
        try:
            element_prepare(holder, coll,
                            lambda e: calls.append(e),
                            guard_log=log)
        except ValueError:
            pass
        else:
            raise AssertionError("bad shape accepted: %r" % (coll,))
        assert calls == []
        assert "zeroed_0xa88" not in element

def test_respelled_field_keys_refuse_and_zero_total_skips_first():
    class Resp(str):
        pass
    def respell(record, name):
        record[Resp(name)] = record.pop(name)
        return record
    element = make_element("a")
    cases = [
        (make_holder(), respell(
            {"field_0x00": 1, "first": [element], "second": []},
            "field_0x00")),
        (make_holder(), respell(
            {"field_0x00": 1, "first": [element], "second": []},
            "first")),
        (make_holder(), respell(
            {"field_0x00": 1, "first": [element], "second": []},
            "second")),
        (respell(make_holder(), "counter"),
         {"field_0x00": 1, "first": [element], "second": []}),
        (respell(make_holder(), "ready"),
         {"field_0x00": 0, "second": []}),
    ]
    for holder, coll in cases:
        calls = []
        log = []
        try:
            element_prepare(holder, coll,
                            lambda e: calls.append(e), guard_log=log)
        except (KeyError, ValueError):
            pass
        else:
            raise AssertionError("respelled field key accepted")
        assert calls == [] and "zeroed_0xa88" not in element
    # A respelled zeroed key refuses before prepare runs.
    bad = respell({"name": "b", "zeroed_0xa88": False}, "zeroed_0xa88")
    try:
        element_prepare(make_holder(),
                        {"field_0x00": 1, "first": [bad], "second": []},
                        lambda e: (_ for _ in ()).throw(
                            AssertionError("prepare called")))
    except ValueError:
        pass
    else:
        raise AssertionError("respelled zeroed key accepted")
    # Zero total: first array and counter stay unread.
    holder = {}
    guard = []
    result = element_prepare(holder, {"field_0x00": 0, "second": []},
                             None, guard_log=guard)
    assert result is guard and holder == {"ready": 1}


def test_prepare_respelling_counter_refuses_store():
    class Resp(str):
        pass
    holder = make_holder()
    element = make_element("a")
    def prepare(el):
        holder[Resp("counter")] = holder.pop("counter")
    try:
        element_prepare(holder,
                        {"field_0x00": 1, "first": [element],
                         "second": []}, prepare)
    except ValueError:
        pass
    else:
        raise AssertionError("respelled counter store accepted")
    assert [type(k) for k in holder if k == "counter"] == [Resp]
    assert "ready" not in holder or holder["ready"] == 0


def test_prepare_respelling_zeroed_refuses():
    class Resp(str):
        pass
    holder = make_holder()
    element = make_element("a")
    def prepare(el):
        el[Resp("zeroed_0xa88")] = el.pop("zeroed_0xa88")
    try:
        element_prepare(holder,
                        {"field_0x00": 1, "first": [element],
                         "second": []}, prepare)
    except ValueError:
        pass
    else:
        raise AssertionError("respelled zeroed store accepted")
    assert [type(k) for k in element if k == "zeroed_0xa88"] == [Resp]
    # The refusal lands before the counter increment and ready.
    assert holder == {"counter": 0, "ready": 0}


def test_later_respelled_store_keys_refuse_before_any_prepare():
    # A respelled zeroed key on a later element (or a respelled
    # holder ready key) must refuse in preflight: the in-loop
    # store checks alone fire only after every earlier element
    # was zeroed, prepared and counted.
    class Resp(str):
        pass
    def respell(record, name):
        record[Resp(name)] = record.pop(name)
        return record
    good = make_element("a")
    bad = respell({"name": "b", "zeroed_0xa88": False}, "zeroed_0xa88")
    cases = [
        (make_holder(),
         {"field_0x00": 2, "first": [good, bad], "second": []}),
        (respell(make_holder(), "ready"),
         {"field_0x00": 2, "first": [good, make_element("b")],
          "second": []}),
    ]
    for holder, coll in cases:
        calls = []
        log = []
        try:
            element_prepare(holder, coll,
                            lambda e: calls.append(e), guard_log=log)
        except ValueError:
            pass
        else:
            raise AssertionError("later respelled store key accepted")
        assert calls == [] and log == []
        assert "zeroed_0xa88" not in good
        assert holder["counter"] == 0
    # Second-array elements get the same preflight store check.
    first = [make_element("f%d" % i) for i in range(8)]
    bad_second = respell({"name": "s", "zeroed_0xa88": False},
                         "zeroed_0xa88")
    calls = []
    try:
        element_prepare(make_holder(),
                        {"field_0x00": 8, "first": first,
                         "second": [bad_second]},
                        lambda e: calls.append(e))
    except ValueError:
        pass
    else:
        raise AssertionError("second-array respelled key accepted")
    assert calls == []
    assert not any("zeroed_0xa88" in e for e in first)


def test_callback_shrinking_array_refuses_with_bounds_error():
    # Bases are reloaded after each callback; a callback that
    # shrinks an array must hit the deliberate bounds refusal,
    # not a raw list-subscript IndexError.
    coll = {"field_0x00": 3,
            "first": [make_element(n) for n in "abc"], "second": []}
    def shrink(element):
        if element["name"] == "a":
            coll["first"] = coll["first"][:1]
    try:
        element_prepare(make_holder(), coll, shrink)
    except IndexError as exc:
        assert "array index out of range" in str(exc)
    else:
        raise AssertionError("shrunk array accepted")


def _main():
    tests = [(name, fn) for name, fn in sorted(globals().items())
             if name.startswith("test_")]
    for name, fn in tests:
        fn()
        print("ok %s" % name)
    print("%d tests passed" % len(tests))
    return 0



def test_pinned_constants_refused_0845():
    # MASK64 rebound to a 32-bit mask wrapped the count formula total,
    # selecting a different element range; MASK32 rebound wrapped the
    # holder counter at 16 bits; either name deleted crashed raw. The
    # names could be rebound or deleted unchecked.
    import element_prepare_115 as mod
    names = ('MASK64', 'MASK32')
    saved = {name: getattr(mod, name) for name in names}
    def refused():
        try:
            mod.count_total({"field_0x00": 0, "second": []})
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
        mod.MASK32 = 0xffff
        try:
            refused()
        finally:
            mod.MASK32 = saved['MASK32']
        del mod.MASK64
        try:
            refused()
        finally:
            mod.MASK64 = saved['MASK64']
    finally:
        for name, value in saved.items():
            setattr(mod, name, value)
    assert mod.MASK64 == 0xffffffffffffffff
    assert mod.MASK32 == 0xffffffff
    assert mod.count_total({'field_0x00': 1, 'second': [0, 0]}) == 3


if __name__ == "__main__":
    raise SystemExit(_main())

