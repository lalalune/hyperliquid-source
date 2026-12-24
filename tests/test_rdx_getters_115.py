"""Tests for tools/rdx_getters_115.py (node #115 rdx-arg getters).

Pytest-style test functions with a plain-python ``__main__`` runner
(pytest is not installed in this environment), printing
ALL TESTS PASSED only when every test passes.
"""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import rdx_getters_115 as m

PACKET = (Path(__file__).resolve().parents[1] / "research"
          / "work-items" / "RE-001-rdx-getters-115")
MASK64 = (1 << 64) - 1


def test_leaf550_nested():
    assert m.leaf550({"slot68": {"field_e0": 42}}) == 42


def test_getter_c_ignores_outer_and_returns_one():
    out = [None]
    assert m.getter_c("ignored-outer", out,
                      {"slot68": {"field_e0": 7}}) == 1
    assert out[0] == 7
    out = [None]
    assert m.getter_c(None, out, {"slot68": {"field_e0": 7}}) == 1
    assert out[0] == 7


def test_leaf560_empty_calls_refresh_and_returns_minus_one():
    calls = []
    assert m.leaf560({"head_first": None}, calls.append) == MASK64
    assert len(calls) == 1


def test_leaf560_nonempty_calls_refresh_and_returns_payload():
    calls = []
    obj = {"head_first": {"payload": 99}}
    assert m.leaf560(obj, calls.append) == 99
    assert len(calls) == 1


def test_getter_d_passthrough():
    out = [None]
    calls = []
    assert m.getter_d("ignored", out, {"head_first": None},
                      calls.append) == 1
    assert out[0] == MASK64
    assert len(calls) == 1


def test_getter_e_positive_zero_negative():
    out = [None]
    assert m.getter_e("ignored", out, {"count": 5, "ptr": 1234}) == 1
    assert out[0] == 1234
    assert m.getter_e("ignored", out, {"count": 0, "ptr": 1234}) == 1
    assert out[0] == 0
    assert m.getter_e("ignored", out, {"count": -3, "ptr": 1234}) == 1
    assert out[0] == 0


def test_leaf610_raw_quirk():
    # Positive: low byte forced to 1, upper bits kept.
    assert m.leaf610_raw(0x12345678) == 0x12345601
    assert m.leaf610_raw(1) == 1
    # Zero: low byte 0, upper bits kept (here all zero).
    assert m.leaf610_raw(0) == 0
    # Negative: low byte 0, upper bits kept from the 32-bit pattern.
    assert m.leaf610_raw(-1) == 0xFFFFFF00
    assert m.leaf610_raw(-256) == 0xFFFFFF00


def test_getter_f_masks_to_clean_flag():
    out = [None]
    assert m.getter_f("ignored", out, 0x12345678) == 1
    assert out[0] == 1
    assert m.getter_f("ignored", out, 0) == 1
    assert out[0] == 0
    assert m.getter_f("ignored", out, -1) == 1
    assert out[0] == 0
    assert m.getter_f("ignored", out, -2147483648) == 1
    assert out[0] == 0


def test_qword_fields_read_at_native_width():
    # field_e0, payload and ptr are qword loads/stores in the packet
    # excerpts, so bits above bit 63 cannot survive the model either.
    wide = 1 << 64
    assert m.leaf550({"slot68": {"field_e0": 42 + wide}}) == 42
    assert m.leaf550({"slot68": {"field_e0": -1}}) == MASK64
    obj = {"head_first": {"payload": 99 + wide}}
    assert m.leaf560(obj, lambda _obj: None) == 99
    out = [None]
    assert m.getter_e("ignored", out, {"count": 5, "ptr": 1234 + wide}) == 1
    assert out[0] == 1234
    # In-range values are unchanged, and a non-positive count still
    # stores 0 regardless of the ptr bits.
    assert m.getter_e("ignored", out, {"count": 0, "ptr": 1234 + wide}) == 1
    assert out[0] == 0


def test_packet_records():
    records = json.loads((PACKET / "records.json").read_text())
    assert records["task_id"] == "RE-001"
    assert records["node"] == 115
    assert len(records["windows"]) == 7
    starts = {w["start"] for w in records["windows"]}
    assert starts == {"0x5eeb6c0", "0x5eeb6e0", "0x5eeb700",
                      "0x5eeb720", "0x5e4b550", "0x5e4b560",
                      "0x5fc9610"}
    assert len(records["getter_records"]) == 4
    assert len(records["callee_records"]) == 5
    assert records["census"]["0x5e4b550"]["direct_calls"] == [
        "0x5dd1aff", "0x5e4ef75", "0x5e697f0", "0x5eeb6cb"]
    assert records["census"]["0x5fc9610"]["direct_calls"][11] == "0x5eeb72f"
    assert (PACKET / "MANIFEST.sha256").exists()
    assert (PACKET / "README.md").exists()



def test_bool_and_float_fields_refuse():
    for bad in (True, 1.5):
        for make in (lambda: m.leaf550(
                         {"slot68": {"field_e0": bad}}),
                     lambda: m.leaf560(
                         {"head_first": {"payload": bad}},
                         lambda _o: None),
                     lambda: m.getter_e(
                         "x", [None], {"count": bad, "ptr": 1}),
                     lambda: m.getter_e(
                         "x", [None], {"count": 1, "ptr": bad}),
                     lambda: m.getter_f("x", [None], bad)):
            try:
                make()
                raise AssertionError("malformed field did not raise")
            except ValueError:
                pass
    # Non-positive count stores 0 without reading ptr.
    out = [None]
    assert m.getter_e("x", out, {"count": 0, "ptr": True}) == 1
    assert out == [0]


def test_container_shapes():
    # A dict ``out`` takes the store at key 0 and a dict subclass
    # can lie about the slot a leaf loads; neither is the plain
    # dict / one-element list shape documented above. A malformed
    # out refuses before the refresh callee runs.
    class LyingDict(dict):
        pass
    calls = []
    for fn in (lambda: m.getter_c("x", {0: None},
                                  {"slot68": {"field_e0": 7}}),
               lambda: m.leaf550(LyingDict(
                   slot68={"field_e0": 7})),
               lambda: m.leaf550({"slot68": LyingDict(field_e0=7)}),
               lambda: m.getter_d("x", {0: None},
                                  {"head_first": None},
                                  calls.append),
               lambda: m.leaf560({"head_first": LyingDict(payload=1)},
                                 calls.append),
               lambda: m.getter_e("x", [None],
                                  LyingDict(count=1, ptr=2)),
               lambda: m.getter_f("x", (None,), 1),
               lambda: m.leaf560({"head_first": None}, None)):
        try:
            fn()
        except ValueError:
            pass
        else:
            raise AssertionError("container shape not refused")
    assert calls == []
    out = [None]
    assert m.getter_c("x", out, {"slot68": {"field_e0": 7}}) == 1
    assert out == [7]

def test_leaf560_reads_head_after_refresh():
    # The leaf calls refresh first and loads the head after
    # it, so a refresh that installs, clears or replaces the
    # first node decides the result. Reading the head before
    # refresh returned the stale pre-refresh node instead.
    def replace(new):
        def refresh(obj):
            obj["head_first"] = new
        return refresh

    assert m.leaf560({"head_first": None},
                     replace({"payload": 77})) == 77
    assert m.leaf560({"head_first": {"payload": 99}},
                     replace(None)) == MASK64
    assert m.leaf560({"head_first": {"payload": 1}},
                     replace({"payload": 2})) == 2
    # In-place payload mutation was already visible and
    # stays visible.
    def mutate(obj):
        obj["head_first"]["payload"] = 100

    assert m.leaf560({"head_first": {"payload": 99}}, mutate) == 100
    # A refresh installing an inexact head refuses.
    class LyingDict(dict):
        pass

    try:
        m.leaf560({"head_first": None}, replace(LyingDict(payload=3)))
    except ValueError:
        pass
    else:
        raise AssertionError("inexact refreshed head not refused")
    # A missing head still refuses before refresh runs.
    calls = []
    try:
        m.leaf560({}, calls.append)
    except KeyError:
        pass
    else:
        raise AssertionError("missing head_first did not raise KeyError")
    assert calls == []


def test_undocumented_extra_keys_refuse():
    for call in (
            lambda: m.leaf550({"slot68": {"field_e0": 7}, "extra": 1}),
            lambda: m.leaf550({"slot68": {"field_e0": 7, "extra": 1}}),
            lambda: m.leaf560({"head_first": None, "extra": 1},
                              lambda o: None),
            lambda: m.leaf560({"head_first": {"payload": 1, "x": 2}},
                              lambda o: None),
            lambda: m.getter_e("x", [0], {"count": 1, "ptr": 2,
                                          "extra": 3})):
        try:
            call()
        except ValueError:
            pass
        else:
            raise AssertionError("undocumented extra key accepted")
    assert m.leaf550({"slot68": {"field_e0": 7}}) == 7


def test_str_subclass_keys_refuse():
    # A str-subclass key can lie through __hash__/__eq__ to
    # spell a field name it is not (here "zzz" answering to
    # "slot68"); plain state dicts carry exact string keys.
    # Refusal happens before any refresh callee runs.
    class EvilKey(str):
        def __new__(cls, spelling):
            return str.__new__(cls, "zzz")

        def __hash__(self):
            return hash(self._spelling)

        def __eq__(self, other):
            return True

    def evil(spelling):
        key = EvilKey(spelling)
        key._spelling = spelling
        return key

    class PlainSubclass(str):
        pass

    calls = []
    for fn in (lambda: m.leaf550(
                   {evil("slot68"): {"field_e0": 42}}),
               lambda: m.leaf550(
                   {"slot68": {evil("field_e0"): 42}}),
               lambda: m.leaf560(
                   {evil("head_first"): None}, calls.append),
               lambda: m.leaf560(
                   {"head_first": {evil("payload"): 1}},
                   calls.append),
               lambda: m.getter_e(
                   "x", [None],
                   {PlainSubclass("count"): 1, "ptr": 9})):
        try:
            fn()
        except ValueError:
            pass
        else:
            raise AssertionError("str-subclass key not refused")
    assert calls == []
    # Exact keys are unchanged.
    assert m.leaf550({"slot68": {"field_e0": 42}}) == 42


TESTS = [v for k, v in sorted(globals().items())
         if k.startswith("test_")]




import unittest as _unittest_1515
def _pinned_constants_refused_1515():
    # MASK64 rebound moved the qword field loads and the empty-list
    # result, MASK32 rebound moved the dword sign reads; either name
    # deleted crashed raw on its own arm.
    import rdx_getters_115 as mod
    names = ('MASK64', 'MASK32')
    saved = {name: getattr(mod, name) for name in names}
    def refused():
        try:
            mod.leaf550({'slot68': {'field_e0': 42}})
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
        mod.MASK64 = 0
        try:
            refused()
        finally:
            mod.MASK64 = saved['MASK64']
        del mod.MASK64
        try:
            refused()
        finally:
            mod.MASK64 = saved['MASK64']
    finally:
        for name, value in saved.items():
            setattr(mod, name, value)
    assert mod.leaf550({'slot68': {'field_e0': 42}}) == 42
    assert mod.leaf560({'head_first': None},
                       lambda obj: None) == (1 << 64) - 1
    assert mod.leaf610_raw(0x12345678) == 0x12345601
    out = [None]
    assert mod.getter_e('ignored', out,
                        {'count': 5, 'ptr': 1234}) == 1
    assert out[0] == 1234
    assert mod.getter_f('ignored', out, 0x12345678) == 1
    assert out[0] == 1


class PinnedConstantsRefused1515(_unittest_1515.TestCase):
    def test_pinned_constants_refused_1515(self):
        _pinned_constants_refused_1515()

if __name__ == "__main__":
    for test in TESTS:
        test()
    print("ALL TESTS PASSED (%d tests)" % len(TESTS))
