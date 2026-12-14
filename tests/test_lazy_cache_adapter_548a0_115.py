"""Tests for tools/lazy_cache_adapter_548a0_115.py (RE-001, node #115).

Run without pytest (not installed on this VM) by importing the module
and calling every test_* function; verify.py does exactly that.
"""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))
from lazy_cache_adapter_548a0_115 import (  # noqa: E402
    CacheSlot, Holder, Out, adapter, build_record, cache_ensure, cleanup,
    getter)


def _fresh_holder():
    return Holder(g540=0x1122334455667788)


def _x():
    return bytes(range(64))


def test_getter_returns_holder_field():
    holder = _fresh_holder()
    assert getter(holder) == 0x1122334455667788


def test_cached_path_writes_status_and_skips_work():
    holder = _fresh_holder()
    slot = holder.cache
    slot.record = "already-cached"
    slot.present = 1
    out = Out("o")
    calls = []
    events = []
    result = adapter(out, holder, _x(), [7], lambda o, r: calls.append(r),
                     events)
    assert result is out
    assert out.writes == {0x00: ("dword", 11), 0x04: ("word", 0),
                          0x08: ("qword", 0)}
    assert calls == []
    assert events == [("acquire",), ("release",)]
    assert slot.key == bytearray(25)


def test_fresh_path_builds_installs_and_notifies():
    holder = _fresh_holder()
    out = Out("o")
    x = _x()
    y = [0xDEADBEEF]
    calls = []
    events = []
    result = adapter(out, holder, x, y,
                     lambda o, r: calls.append((o, r)), events)
    assert result is out
    assert holder.cache.key == x[:25]
    record = holder.cache.record
    assert record.g == 0x1122334455667788
    assert record.blob == x[:32]
    assert record.moved == 0xDEADBEEF
    assert y == [0]
    assert holder.cache.present == 1
    assert len(calls) == 1 and calls[0][0] is out and calls[0][1] is record
    kinds = [e[0] for e in events]
    assert kinds == ["acquire", "alloc", "build_record", "notifier",
                     "release"]


def test_fresh_then_cached_second_call_is_cached():
    holder = _fresh_holder()
    out = Out("o")
    x = _x()
    calls = []
    adapter(out, holder, x, [5], lambda o, r: calls.append(r), [])
    record = holder.cache.record
    out2 = Out("o2")
    events = []
    adapter(out2, holder, x, [9], lambda o, r: calls.append(r), events)
    assert holder.cache.record is record
    assert len(calls) == 1
    assert events == [("acquire",), ("release",)]
    assert out2.writes[0x00] == ("dword", 11)


def test_builder_unit_fields_and_y_consumed():
    y = [42]
    events = []
    record = build_record(7, bytes(range(40)), y, events)
    assert record.g == 7
    assert record.blob == bytes(range(32))
    assert record.moved == 42
    assert y == [0]
    assert events[0][0] == "build_record"


def test_key_and_blob_share_first_25_bytes():
    holder = _fresh_holder()
    x = bytes(range(64, 128))
    adapter(Out("o"), holder, x, [1], None, [])
    assert bytes(holder.cache.key) == holder.cache.record.blob[:25]


def test_adapter_returns_first_argument_on_fresh_path():
    holder = _fresh_holder()
    out = Out("o")
    assert adapter(out, holder, _x(), [3], None, []) is out


def test_cleanup_after_allocation_frees_then_releases():
    events = []
    cleanup("record", events)
    assert events == [("free_record", 0x30), ("release",), ("resume",)]


def test_cleanup_before_allocation_only_releases():
    events = []
    cleanup(None, events)
    assert events == [("release",), ("resume",)]


def test_null_inputs_raise():
    try:
        adapter(Out("o"), None, _x(), [1], None, [])
    except ValueError:
        pass
    else:
        raise AssertionError("null holder must raise")
    try:
        cache_ensure(None, CacheSlot(), 0, _x(), [1], None, [])
    except ValueError:
        pass
    else:
        raise AssertionError("null out must raise")


def test_cache_landing_pads_follow_record_ownership():
    from unittest.mock import patch

    for stage in ("build", "notify"):
        slot, events, moved = CacheSlot(), [], [27]
        failure = RuntimeError(stage)

        def notify(out, record):
            assert record is slot.record
            raise failure

        # Fail the call site independently of Python input checks.
        try:
            if stage == "build":
                with patch("lazy_cache_adapter_548a0_115.build_record", side_effect=failure):
                    cache_ensure(Out("o"), slot, 11, _x(), moved, notify, events)
            else:
                cache_ensure(Out("o"), slot, 11, _x(), moved, notify, events)
        except RuntimeError as exc:
            assert exc is failure
        else:
            raise AssertionError("missing " + stage + " exception")
        assert events[-2:] == [("release",), ("resume",)]
        if stage == "build":
            assert events[-3] == ("free_record", 0x30)
            assert slot.record is None and slot.present == 0 and moved == [27]
        else:
            assert all(e[0] != "free_record" for e in events)
            assert slot.record.moved == 27 and slot.present == 1 and moved == [0]
            again = []
            cache_ensure(Out("o"), slot, 11, _x(), moved, notify, again)
            assert again == [("acquire",), ("release",)]


def test_failed_allocation_preserves_key_and_retries_before_consuming_y():
    holder = _fresh_holder()
    slot = holder.cache
    events, moved = [], [5]
    failure = MemoryError("allocation failed")
    out = Out("o")

    def reject(size):
        assert size == 0x30 and slot.key == _x()[:25]
        assert slot.record is None and slot.present == 0
        raise failure

    try:
        adapter(out, holder, _x(), moved, None, events, allocate=reject)
    except MemoryError as exc:
        assert exc is failure
    else:
        raise AssertionError("allocation exception must propagate")
    assert events == [("acquire",), ("alloc", 0x30), ("release",), ("resume",)]
    assert slot.record is None and slot.present == 0 and moved == [5]
    assert slot.key == _x()[:25] and out.writes == {}
    retry, sizes = [], []
    adapter(out, holder, _x(), moved, None, retry, allocate=sizes.append)
    assert sizes == [0x30] and slot.record.moved == 5 and moved == [0]
    cached = []
    adapter(out, holder, b"", [], None, cached, allocate=reject)
    assert cached == [("acquire",), ("release",)]


def test_notifier_receives_reloaded_slot_and_keeps_publication():
    class ChangedAfterPublish(CacheSlot):
        def __setattr__(self, name, value):
            super().__setattr__(name, value)
            if name == "present" and value == 1:
                self.record = replacement

    replacement = object()
    slot = ChangedAfterPublish()
    events = []
    error = RuntimeError("notifier failed")

    def notify(out, record):
        assert record is replacement
        raise error

    try:
        cache_ensure(Out("o"), slot, 7, _x(), [5], notify, events)
    except RuntimeError as exc:
        assert exc is error
    else:
        raise AssertionError("notifier exception must propagate")
    assert slot.record is replacement and slot.present == 1
    assert events[-3:] == [("notifier", replacement), ("release",), ("resume",)]
    assert all(e[0] != "free_record" for e in events)


def test_short_key_stops_before_allocation():
    events = []
    try:
        cache_ensure(Out("o"), CacheSlot(), 7, b"x" * 10, [5], None, events)
    except ValueError:
        assert events == [("acquire",)]
        return
    raise AssertionError("short key must raise")


def test_cache_call_sites_and_exception_tables():
    import hashlib
    import struct
    from freeze_snapshot_115 import TARGET, SHA256, read_va

    data = TARGET.read_bytes()
    assert hashlib.sha256(data).hexdigest() == SHA256
    for fde, start, length, table in (
            (0x1412614, 0x61bcde0, 0x104, 0x429b36),
            (0x1412664, 0x61bcda6, 0x34, 0x429b50)):
        pc, size, aug, lsda = struct.unpack("<iIBi", read_va(data, fde + 8, 13))
        assert (fde+8+pc, size, aug, fde+17+lsda) == (start, length, 4, table)
    for va, expected in (
            (0x429b36, "ffff0116 39050000 a90105ec0100 c30105f80100 dd0105ec0100"),
            (0x429b50, "ffff0104 2a050000"),
            (0x61bce85, "0f114b09 e8423f2300"),
            (0x61bceaf, "498707 c6436801 4889ef 488b7360 e86efbffff"),
            (0x61bcecc, "f30f1efa 4889c3 e9ddfeffff"),
            (0x61bced8, "f30f1efa 4889c3 e9c2feffff"),
            (0x61bcda6, "488b7c2408 be30000000 e8cb3f2300 4c89f7 e83385f1ff")):
        raw = bytes.fromhex(expected)
        assert read_va(data, va, len(raw)) == raw, hex(va)


def test_inexact_holder_out_bytes_and_y_refused():
    class LyingBytes(bytes):
        def __bytes__(self):
            return b"Z" * 64

    holder = _fresh_holder()
    events = []
    try:
        adapter(Out("o"), holder, LyingBytes(bytes(range(64))), [5],
                None, events)
        raise AssertionError("inexact X accepted")
    except ValueError:
        pass
    assert holder.cache.key == bytearray(25)
    assert holder.cache.record is None and holder.cache.present == 0
    assert ("alloc", 0x30) not in events

    class LyingHolder(Holder):
        @property
        def cache(self):
            return CacheSlot()

        @cache.setter
        def cache(self, value):
            pass

    try:
        adapter(Out("o"), LyingHolder(7), _x(), [5], None, [])
        raise AssertionError("inexact holder accepted")
    except ValueError:
        pass

    class SwallowOut(Out):
        def write_dword(self, offset, value):
            pass

        def write_word(self, offset, value):
            pass

        def write_qword(self, offset, value):
            pass

    holder = _fresh_holder()
    holder.cache.record = "already-cached"
    try:
        adapter(SwallowOut("o"), holder, b"", [], None, [])
        raise AssertionError("inexact out accepted")
    except ValueError:
        pass

    class LyingY(list):
        def __setitem__(self, index, value):
            pass

    holder = _fresh_holder()
    try:
        adapter(Out("o"), holder, _x(), LyingY([5]), None, [])
        raise AssertionError("inexact Y accepted")
    except ValueError:
        pass
    assert holder.cache.record is None and holder.cache.present == 0


def test_native_width_exactness():
    from array import array
    # A list-of-ints X and a bool [Y] qword refuse on the fresh path
    # with the slot key/record/present untouched and nothing built.
    for x, y in ((list(range(64)), [7]), (bytes(64), [True]),
                 (bytes(64), [1.0])):
        holder = _fresh_holder()
        events = []
        try:
            adapter(Out("o"), holder, x, y, None, events)
        except ValueError:
            pass
        else:
            raise AssertionError("malformed fresh-path input accepted")
        assert holder.cache.key == bytearray(25)
        assert holder.cache.record is None and holder.cache.present == 0
        assert ("alloc", 0x30) not in events
    # A multi-byte-format memoryview X copies its underlying bytes.
    holder = _fresh_holder()
    raw = bytes(range(64))
    words = array("H")
    words.frombytes(raw)
    y = [(1 << 64) + 9]
    adapter(Out("o"), holder, memoryview(words), y, None, [])
    assert bytes(holder.cache.key) == raw[:25]
    assert holder.cache.record.blob == raw[:32]
    assert holder.cache.record.moved == 9 and y[0] == 0
    # The cached arm never reads X or Y.
    holder = _fresh_holder()
    holder.cache.record = "already-cached"
    out = Out("o")
    adapter(out, holder, [1, 2, 3], [True], None, [])
    assert out.writes[0x00] == ("dword", 11)
