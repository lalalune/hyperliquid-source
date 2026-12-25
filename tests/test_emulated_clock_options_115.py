"""Tests for the EmulatedSystemClock options model.

Grounded in research/work-items/RE-001-emulated-clock-options-115/:
the bool parser accepts exactly "true"/"1"/"false"/"0"; the
time_elapse_only_sleep setter writes both flags; the mock_sleep setter
writes only +0x49; SleepForMicroseconds advances the +0x40 offset when
either flag is set and skips the real sleep only when mock_sleep is
set; GetCurrentTime returns the stored +0x30 time while emulating.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import pytest
from emulated_clock_options_115 import (
    EmulatedClockOptions, format_bool, parse_bool,
)


class FakeClock:
    """Stand-in for the wrapped SystemClock."""

    def __init__(self, micros=1_000_000, nanos=1_000_000_000,
                 current_time=1_337_038_800):
        self.micros = micros
        self.nanos = nanos
        self.current_time = current_time
        self.slept = []

    def now_micros(self):
        return self.micros

    def now_nanos(self):
        return self.nanos

    def sleep_for_microseconds(self, duration_us):
        self.slept.append(duration_us)

    def get_current_time(self):
        return self.current_time


def test_parse_bool_accepted_spellings():
    assert parse_bool("true") is True
    assert parse_bool("1") is True
    assert parse_bool("false") is False
    assert parse_bool("0") is False


def test_parse_bool_rejects_other_spellings():
    for bad in ("yes", "True", "TRUE", "2", "", " true", "tru"):
        with pytest.raises(ValueError):
            parse_bool(bad)


def test_option_name_and_bool_spelling_are_exact_text():
    # Tuple membership / name comparison fall back to the operand's
    # reflected __eq__: an object answering True to everything
    # parsed as "true" and matched the first option name, writing
    # both flags without naming either.
    class Spoof:
        def __eq__(self, other):
            return True

        def __hash__(self):
            return 0

    class FakeStr(str):
        def __eq__(self, other):
            return True

    opts = EmulatedClockOptions(FakeClock())
    for bad in (Spoof(), FakeStr("nope"), b"true", True):
        with pytest.raises(ValueError):
            parse_bool(bad)
    for bad_name in (Spoof(), FakeStr("nope"), b"mock_sleep"):
        with pytest.raises(KeyError):
            opts.get_option(bad_name)
        with pytest.raises(KeyError):
            opts.set_option(bad_name, "true")
    assert opts.time_elapse_only_sleep is False
    assert opts.mock_sleep is False
    opts.set_option("mock_sleep", "true")
    assert opts.get_option("mock_sleep") == "true"


def test_getters_format_flags():
    opts = EmulatedClockOptions(FakeClock(), time_elapse_only_sleep=True)
    assert opts.get_option("time_elapse_only_sleep") == "true"
    assert opts.get_option("mock_sleep") == "false"
    assert format_bool(False) == "false"


def test_unknown_option_raises():
    opts = EmulatedClockOptions(FakeClock())
    with pytest.raises(KeyError):
        opts.get_option("supports_direct_io")
    with pytest.raises(KeyError):
        opts.set_option("supports_direct_io", "true")


def test_time_elapse_setter_writes_both_flags():
    opts = EmulatedClockOptions(FakeClock())
    opts.set_option("time_elapse_only_sleep", "true")
    assert opts.time_elapse_only_sleep is True
    assert opts.mock_sleep is True
    opts.set_option("time_elapse_only_sleep", "0")
    assert opts.time_elapse_only_sleep is False
    assert opts.mock_sleep is False


def test_mock_sleep_setter_writes_only_mock():
    opts = EmulatedClockOptions(FakeClock(), time_elapse_only_sleep=True)
    opts.set_option("mock_sleep", "false")
    assert opts.mock_sleep is False
    assert opts.time_elapse_only_sleep is True


def test_sleep_neither_flag_delegates_without_offset():
    wrapped = FakeClock()
    opts = EmulatedClockOptions(wrapped)
    opts.sleep_for_microseconds(500)
    assert opts.offset_us == 0
    assert opts.sleep_count == 1
    assert wrapped.slept == [500]
    assert opts.real_sleeps == [500]


def test_sleep_mock_advances_offset_and_skips_real_sleep():
    wrapped = FakeClock()
    opts = EmulatedClockOptions(wrapped, mock_sleep=True)
    opts.sleep_for_microseconds(700)
    assert opts.offset_us == 700
    assert wrapped.slept == []
    assert opts.real_sleeps == []


def test_sleep_time_elapse_advances_offset_and_still_sleeps():
    wrapped = FakeClock()
    opts = EmulatedClockOptions(wrapped, time_elapse_only_sleep=True)
    opts.sleep_for_microseconds(300)
    assert opts.offset_us == 300
    assert wrapped.slept == [300]
    assert opts.real_sleeps == [300]


def test_get_current_time_emulated_vs_delegated():
    wrapped = FakeClock(current_time=9_999)
    opts = EmulatedClockOptions(wrapped, stored_time=1_337_038_800,
                                time_elapse_only_sleep=True)
    assert opts.get_current_time() == 1_337_038_800
    opts.set_option("time_elapse_only_sleep", "false")
    # Unsetting time_elapse also clears mock_sleep (setter writes both).
    assert opts.get_current_time() == 9_999


def test_get_current_time_adds_offset_in_seconds():
    # The 0x6025f92..0x6025fae tail adds +0x40/1,000,000 to the output
    # on both the emulated and the delegated path.
    wrapped = FakeClock(current_time=9_999)
    opts = EmulatedClockOptions(wrapped, stored_time=1_337_038_800,
                                time_elapse_only_sleep=True)
    opts.sleep_for_microseconds(2_500_000)  # +2 s, mock set by setter
    assert opts.get_current_time() == 1_337_038_802
    # Delegated path, fresh clock: +1 s from the offset.
    wrapped2 = FakeClock(current_time=9_999)
    opts2 = EmulatedClockOptions(wrapped2, mock_sleep=True)
    opts2.sleep_for_microseconds(1_500_000)
    opts2.set_option("mock_sleep", "false")
    assert opts2.get_current_time() == 10_000


def test_get_current_time_sub_second_offset_adds_nothing():
    wrapped = FakeClock(current_time=9_999)
    opts = EmulatedClockOptions(wrapped, stored_time=1_337_038_800,
                                time_elapse_only_sleep=True)
    opts.sleep_for_microseconds(999_999)
    assert opts.get_current_time() == 1_337_038_800


def test_now_micros_nanos_use_offset():
    wrapped = FakeClock(micros=1_000_000, nanos=1_000_000_000)
    opts = EmulatedClockOptions(wrapped, mock_sleep=True)
    opts.sleep_for_microseconds(250)
    assert opts.now_micros() == 1_000_250
    assert opts.now_nanos() == 1_000_250_000
    opts.set_option("time_elapse_only_sleep", "true")
    assert opts.now_micros() == 250
    assert opts.now_nanos() == 250_000


def test_native_width_exactness():
    # Flag bytes and the signed 64-bit time/offset fields refuse
    # bool/float spellings instead of aliasing 1; a refused sleep
    # changes no state and performs no real sleep.
    with pytest.raises(ValueError):
        format_bool(1.0)
    with pytest.raises(ValueError):
        EmulatedClockOptions(FakeClock(), stored_time=True)
    with pytest.raises(ValueError):
        EmulatedClockOptions(FakeClock(), mock_sleep=1.0)
    wrapped = FakeClock()
    opts = EmulatedClockOptions(wrapped, mock_sleep=True)
    for bad in (True, 1.0):
        with pytest.raises(ValueError):
            opts.sleep_for_microseconds(bad)
    assert opts.sleep_count == 0 and opts.offset_us == 0
    assert wrapped.slept == [] and opts.real_sleeps == []
    opts.mock_sleep = 1.0
    with pytest.raises(ValueError):
        opts.sleep_for_microseconds(5)
    assert opts.sleep_count == 0
    # 0x6025b70 executes movslq %esi,%rax: duration_us is signed 32-bit
    # int (micros), sign-extended to 64-bit before lock add %rax,0x40(%rdi).
    opts = EmulatedClockOptions(FakeClock(), mock_sleep=True)
    opts.sleep_for_microseconds((1 << 32) + 250)
    assert opts.offset_us == 250 and opts.now_micros() == 1_000_250
    opts2 = EmulatedClockOptions(FakeClock(), mock_sleep=True)
    opts2.sleep_for_microseconds(1 << 31)
    assert opts2.offset_us == -(1 << 31)
    wrapped2 = FakeClock()
    opts3 = EmulatedClockOptions(wrapped2)
    opts3.sleep_for_microseconds(0xFFFFFFFF)
    assert wrapped2.slept == [-1] and opts3.real_sleeps == [-1]


def test_sleep_count_wraps_at_u32_width():
    # 0x6025b44 executes `lock addl $0x1,0x38(%rdi)`: +0x38 is a 32-bit
    # dword counter (u32), so 0xffffffff wraps to 0.
    opts = EmulatedClockOptions(FakeClock(), mock_sleep=True)
    opts.sleep_count = 0xFFFFFFFF
    opts.sleep_for_microseconds(1)
    assert opts.sleep_count == 0
    opts.sleep_for_microseconds(1)
    assert opts.sleep_count == 1


def test_wrapped_callee_required_before_state_stores():
    # A missing/non-callable wrapped method on the taken arm
    # refuses before the sleep count/offset advance; arms that
    # never delegate never read the wrapped clock.
    opts = EmulatedClockOptions(None, mock_sleep=True)
    opts.sleep_for_microseconds(700)
    assert opts.offset_us == 700 and opts.sleep_count == 1
    opts = EmulatedClockOptions(None)
    with pytest.raises(ValueError):
        opts.sleep_for_microseconds(700)
    assert opts.sleep_count == 0 and opts.offset_us == 0
    assert opts.real_sleeps == []
    wrapped = FakeClock()
    opts = EmulatedClockOptions(wrapped)
    opts.real_sleeps = ()
    with pytest.raises(ValueError):
        opts.sleep_for_microseconds(5)
    assert wrapped.slept == [] and opts.sleep_count == 0
    # Delegating reads require their callee; emulating reads do not.
    opts = EmulatedClockOptions(None, time_elapse_only_sleep=True)
    assert opts.now_micros() == 0 and opts.now_nanos() == 0
    assert opts.get_current_time() == 0x4FB647D0
    opts = EmulatedClockOptions(None)
    for read in (opts.now_micros, opts.now_nanos,
                 opts.get_current_time):
        with pytest.raises(ValueError):
            read()


def test_set_option_checks_name_before_parsing_value():
    # OptionTypeInfo map lookup (0x6505960 / 0x6505920) runs before the
    # setter calls parse_bool (0x61d1480), so an unknown option raises
    # KeyError even when the value spelling is invalid.
    opts = EmulatedClockOptions(FakeClock())
    with pytest.raises(KeyError):
        opts.set_option("unknown_option", "not_a_bool")
    with pytest.raises(KeyError):
        opts.set_option("supports_direct_io", 123)


def test_now_micros_and_now_nanos_return_unsigned_u64():
    # NowMicros (0x60259e0) and NowNanos (0x60259a0) return uint64_t in %rax.
    wrapped = FakeClock(micros=(1 << 63) - 10, nanos=(1 << 64) - 500)
    opts = EmulatedClockOptions(wrapped, mock_sleep=True)
    opts.sleep_for_microseconds(20)
    assert opts.now_micros() == (1 << 63) + 10
    assert opts.now_nanos() == 19_500
    opts2 = EmulatedClockOptions(FakeClock(), time_elapse_only_sleep=True)
    opts2.sleep_for_microseconds(-1)
    assert opts2.now_micros() == (1 << 64) - 1
    assert opts2.now_nanos() == (1 << 64) - 1000
