"""Tests for the node #115 memtable iterator step-and-fill
0x5f08790 (RE-014 validation).

Runs under plain python3 via the __main__ runner below (pytest is
not installed on this VM); the packet checker runs this file the
same way. Each test pins one rule from the verbatim disassembly in
research/work-items/RE-014-memtable-iterator-step-fill-115/.
"""

import json
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))

from memtable_iterator_step_fill_115 import (  # noqa: E402
    StepFill, decode_varint, parse_length_prefix,
)

PACKET = os.path.join(
    os.path.dirname(__file__), "..", "research", "work-items",
    "RE-014-memtable-iterator-step-fill-115",
)


def base(**over):
    cfg = {
        "known_step": True,
        "perf_byte": 0,
        "inner_advance": lambda: None,
        "inner_valid": lambda: True,
        "predicate_known": True,
        "width": 0,
        "provider_default": True,
        "default_buffer": lambda: bytes([5]) + b"hello",
    }
    cfg.update(over)
    return StepFill(**cfg)


def test_length_prefix_single_byte():
    assert parse_length_prefix(bytes([5]) + b"hello") == (1, 5)


def test_length_prefix_zero_length():
    assert parse_length_prefix(bytes([0])) == (1, 0)


def test_length_prefix_boundary_0x7f():
    assert parse_length_prefix(bytes([0x7F]) + b"x" * 127) == (1, 0x7F)


def test_length_prefix_varint():
    # 0x80 0x01 decodes to 128; the slice starts past both bytes.
    assert parse_length_prefix(bytes([0x80, 0x01]) + b"y" * 128) == (2, 128)


def test_varint_bound():
    try:
        decode_varint(bytes([0x80] * 5))
        raise AssertionError("over-long varint must fail")
    except ValueError:
        pass


def test_varint_dword_wrap():
    # Fifth-byte bits above bit 31 wrap out of the dword result;
    # they do not widen the length past 2**32 - 1.
    assert decode_varint(bytes([0xFF, 0xFF, 0xFF, 0xFF, 0x7F])) == \
        (0xFFFFFFFF, 5)
    assert decode_varint(bytes([0x80, 0x80, 0x80, 0x80, 0x10])) == (0, 5)
    assert parse_length_prefix(bytes([0xFF, 0xFF, 0xFF, 0xFF, 0x7F])) == \
        (5, 0xFFFFFFFF)


def test_dispatch_equal_runs_inline_advance_and_perf():
    events = []

    def adv():
        events.append("adv")

    m = base(perf_byte=2, inner_advance=adv,
             perf_helper=lambda: events.append("helper"))
    ok, out = m.run()
    assert ok and out == (1, 5, 0x100)
    assert m.counters["perf_148"] == 1
    assert "inner_advance" in m.events


def test_perf_counter_gated_on_tls_byte():
    m = base(perf_byte=1, perf_helper=lambda: None)
    m.run()
    assert m.counters["perf_148"] == 0


def test_dispatch_unequal_calls_slot_and_skips_inline():
    m = base(known_step=False, dispatch_slot=lambda: None,
             initial_valid=True, initial_status=(0, 0, None))
    ok, out = m.run()
    assert ok and out == (1, 5, 0x100)
    assert "dispatch_slot" in m.events
    assert "inner_advance" not in m.events
    assert m.counters["perf_148"] == 0


def test_width_zero_fill_gate_needs_valid():
    m = base(inner_valid=lambda: False)
    assert m.run() == (False, None)


def test_unknown_predicate_false_returns_false():
    calls = []

    def pred():
        calls.append(1)
        return False

    m = base(width=0, predicate_known=False, predicate=pred)
    assert m.run() == (False, None)
    assert len(calls) == 1


def test_width_nonzero_runs_reader_then_fills():
    seen = {}

    def reader():
        seen["ran"] = True
        return (0, 0, None)

    m = base(width=8, reader=reader)
    ok, out = m.run()
    assert seen["ran"] and ok and out == (1, 5, 0x100)


def test_width_nonzero_valid_false_skips_reader():
    seen = {}

    def reader():
        seen["ran"] = True
        return (0, 0, None)

    m = base(width=8, inner_valid=lambda: False, reader=reader)
    assert m.run() == (False, None)
    assert "ran" not in seen


def test_reader_failure_reports_and_returns_false():
    m = base(width=8, reader=lambda: (3, 1, "detail"),
             report=lambda: None)
    assert m.run() == (False, None)
    assert m.reported == ["detail"]
    assert "report" in m.events


def test_reader_frees_old_detail_after_install():
    m = base(width=8, reader=lambda: (0, 0, "new"),
             initial_status=(0, 0, "old"))
    # The width-nonzero path overwrites status via the reader; the
    # free event must follow the reader call in event order.
    m.run()
    assert m.events.index("reader") < m.events.index("free_old_detail")


def test_unknown_predicate_false_rejoin_second_call():
    calls = {"n": 0}

    def pred():
        calls["n"] += 1
        return calls["n"] == 2

    m = base(width=8, predicate_known=False, predicate=pred,
             reader=lambda: (0, 0, None))
    # First call False -> rejoin -> second call True -> provider.
    ok, out = m.run()
    assert ok and out == (1, 5, 0x100)
    assert calls["n"] == 2


def test_non_default_provider_returns_its_pair():
    m = base(provider_default=False,
             provider=lambda: ("ptr", 42))
    ok, out = m.run()
    assert ok and out == ("ptr", 42, 0x100)


def test_default_buffer_recorded_at_entry_only_for_inline_parse():
    for buf, offset, length in ((b"\x05hello", 1, 5), (b"\x80\x01" + bytes(128), 2, 128)):
        seen = []

        def buffer():
            seen.append(m.events.copy())
            return buf

        m = base(default_buffer=buffer)
        assert m.run() == (True, (offset, length, 0x100))
        assert seen == [["inner_advance", "inner_valid", "default_buffer"]]
        assert m.events == seen[0]
    m = base(width=8, reader=lambda: (0, 0, None), provider_default=False,
             provider=lambda: (17, 3))
    assert m.run() == (True, (17, 3, 0x100))
    assert m.events == ["inner_advance", "inner_valid", "reader", "provider"]


def test_default_buffer_refusal_before_and_after_callback():
    for callback in (None, 7, lambda: b""):
        m = base(default_buffer=callback)
        if callback is None:
            del m.cfg["default_buffer"]
        try:
            m.run()
        except ValueError as exc:
            called = callable(callback)
            assert str(exc) == ("empty buffer" if called else "default_buffer callee is required")
            assert m.events == ["inner_advance", "inner_valid"] + (["default_buffer"] if called else [])
        else:
            raise AssertionError("bad default buffer accepted")


def test_step_override_rejoins_after_width_check():
    m = base(known_step=False, dispatch_slot=lambda: None,
             initial_valid=True, width=8)
    assert m.run() == (True, (1, 5, 0x100))
    assert m.events == ["dispatch_slot", "default_buffer"]


def test_reader_status_byte_and_existing_error_gate():
    m = base(width=8, initial_status=(1, 0, "old"))
    assert m.run() == (False, None)
    assert m.events == ["inner_advance", "inner_valid"]
    assert m.status == (1, 0, "old")
    for old in (None, "old"):
        m = base(width=8, initial_status=(0x100, 0, old),
                 reader=lambda: (0x100, 0x10002, "new"))
        assert m.run() == (True, (1, 5, 0x100))
        assert m.status == (0x100, 2, "new")
        assert m.reported == []
        free = ["free_old_detail"] if old is not None else []
        assert m.events == ["inner_advance", "inner_valid", "reader"] + free + ["default_buffer"]


def test_virtual_predicate_selects_provider_after_report():
    for permit in (False, True):
        decisions = iter((True, permit))
        m = base(width=8, predicate_known=False, predicate=lambda: next(decisions),
                 inner_valid=lambda: False, reader=lambda: (2, 0, "bad"),
                 report=lambda: None)
        assert m.run() == ((True, (1, 5, 0x100)) if permit else (False, None))
        assert m.reported == ["bad"]
        assert m.events == ["inner_advance", "inner_valid", "predicate", "reader",
                            "report", "predicate"] + (["default_buffer"] if permit else [])


def test_packet_records_window():
    records = json.load(open(os.path.join(PACKET, "records.json")))
    assert records["window"]["address_range"] == "0x5f08790..0x5f08a2b"
    assert records["window"]["size_bytes"] == 603
    assert records["census"]["relative_slots"] == ["0x64cc688"]
    assert records["provider_gate"]["compared_against"].startswith(
        "relocated GOT slot 0x64ed7b0")

def test_native_width_exactness():
    for make in (lambda: decode_varint("abc"),
                 lambda: decode_varint([1]),
                 lambda: decode_varint(b"\x01", limit=True),
                 lambda: decode_varint(b"\x01", limit=-1),
                 lambda: parse_length_prefix("hello"),
                 lambda: StepFill(perf_byte=1.0).run(),
                 lambda: StepFill(width=True).run(),
                 lambda: StepFill(initial_status=(True, 0, None)),
                 lambda: StepFill(known_step=1.0).run(),
                 lambda: StepFill(predicate_known=1).run(),
                 lambda: StepFill(initial_valid=1),
                 lambda: StepFill(provider_default="yes").run(),
                 lambda: base(width=8, reader=lambda: (0, 0)).run(),
                 lambda: base(provider_default=False,
                              provider=lambda: (1,)).run()):
        try:
            make()
        except ValueError:
            pass
        else:
            raise AssertionError("accepted non-exact spelling")
    # Perf byte 0x101 reads as byte 1: helper not called.
    calls = []
    m = StepFill(perf_byte=0x101, width=0,
                 perf_helper=lambda: calls.append(1),
                 inner_advance=lambda: None,
                 inner_valid=lambda: True,
                 default_buffer=lambda: b"\x01x")
    assert m.run()[0] is True and calls == []


def test_review_exactness_gaps():
    # Reader code/subcode and provider length are exact, and a
    # refused reader leaves the prior status unoverwritten.
    m = StepFill(width=1, inner_advance=lambda: None,
                 inner_valid=lambda: True,
                 reader=lambda: (True, 0, None),
                 default_buffer=lambda: b"\x01x")
    try:
        m.run()
    except ValueError:
        pass
    else:
        raise AssertionError("bool reader code accepted")
    assert m.status == (0, 0, None) and m.reported == []
    m = StepFill(width=0, initial_valid=True, provider_default=False,
                 inner_advance=lambda: None, inner_valid=lambda: True,
                 provider=lambda: (0x1000, True))
    try:
        m.run()
    except ValueError:
        pass
    else:
        raise AssertionError("bool provider length accepted")
    assert decode_varint(memoryview(b"\x01")) == (1, 1)
    try:
        decode_varint(memoryview(bytearray(b"\x01\x02\x03"))[::2])
    except ValueError:
        pass
    else:
        raise AssertionError("non-contiguous buffer accepted")
    try:
        StepFill(initial_status=(0, 0))
    except ValueError:
        pass
    else:
        raise AssertionError("wrong-arity initial_status accepted")
    # perf_byte is unread on the dispatch arm.
    m = StepFill(known_step=False, perf_byte=True, width=0,
                 initial_valid=True,
                 dispatch_slot=lambda: None,
                 default_buffer=lambda: b"\x01x")
    assert m.run()[0] is True


def test_perf_counter_exact_key_and_qword_wrap():
    # Only an exact str key spells the perf_148 qword slot, and
    # the increment wraps at qword width.
    class ForgedKey(str):
        pass

    calls = []
    m = base(perf_byte=2, perf_helper=lambda: calls.append(1))
    m.counters = {ForgedKey("perf_148"): 0}
    try:
        m.run()
    except ValueError:
        pass
    else:
        raise AssertionError("str-subclass perf counter key accepted")
    assert calls == []
    for preset, expected in ((2 ** 64 - 1, 0), (-1, 0), (2 ** 64, 1)):
        m = base(perf_byte=2, perf_helper=lambda: None)
        m.counters = {"perf_148": preset}
        m.run()
        assert m.counters == {"perf_148": expected}
    # A helper that leaves a bool spelling is refused at the
    # increment instead of aliasing True + 1 == 2.
    m = base(perf_byte=2,
             perf_helper=lambda: m.counters.__setitem__(
                 "perf_148", True))
    try:
        m.run()
    except ValueError:
        pass
    else:
        raise AssertionError("bool perf counter after helper accepted")


def main():
    tests = [v for k, v in sorted(globals().items())
             if k.startswith("test_")]
    for fn in tests:
        fn()
        print("ok", fn.__name__)
    print("%d tests passed" % len(tests))
    return 0


def test_exact_callee_config_and_varint_bound():
    # The decoder bound is five bytes: a wider limit decoded a
    # six-byte spelling; unknown config keys were silently kept.
    try:
        decode_varint(bytes([0x80] * 5 + [0x01]), limit=6)
    except ValueError:
        pass
    else:
        raise AssertionError("over-bound varint limit accepted")

    class Forged(bytes):
        def __getitem__(self, index):
            return 1

    for make in (lambda: decode_varint(Forged(b"\x02")),
                 lambda: StepFill(bogus_key=1),
                 lambda: StepFill(initial_status=[0, 0, None])):
        try:
            make()
        except ValueError:
            pass
        else:
            raise AssertionError("malformed config/buffer accepted")
    # A missing/non-callable callee on the taken arm refuses
    # before its event is recorded.
    m = StepFill(known_step=False, width=0, initial_valid=True,
                 default_buffer=lambda: b"\x01x")
    try:
        m.run()
    except ValueError:
        pass
    else:
        raise AssertionError("missing dispatch_slot accepted")
    assert m.events == []
    m = base(inner_advance=42)
    try:
        m.run()
    except ValueError:
        pass
    else:
        raise AssertionError("non-callable inner_advance accepted")
    assert m.events == []
    # A list reader result is not the documented status triple,
    # and the prior status stays unoverwritten.
    m = base(width=8, reader=lambda: [0, 0, None])
    try:
        m.run()
    except ValueError:
        pass
    else:
        raise AssertionError("list reader result accepted")
    assert m.status == (0, 0, None) and m.reported == []
    # Zero 64-bit old_detail pointer qword (0 or 1<<64) skips delete[] per 0x5f089ab.
    for zero in (0, 1 << 64):
        mz = base(width=8, initial_status=(0, 0, zero), reader=lambda: (0, 0, None))
        mz.run()
        assert "free_old_detail" not in mz.events
    mnz = base(width=8, initial_status=(0, 0, 1), reader=lambda: (0, 0, None))
    mnz.run()
    assert "free_old_detail" in mnz.events


if __name__ == "__main__":
    sys.exit(main())
