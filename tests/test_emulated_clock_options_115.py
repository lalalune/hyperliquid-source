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
    # Wide durations wrap at signed qword width.
    opts = EmulatedClockOptions(FakeClock(), mock_sleep=True)
    opts.sleep_for_microseconds((1 << 64) + 250)
    assert opts.offset_us == 250 and opts.now_micros() == 1_000_250



def test_exact_shapes_refuse_subclass_substitution():
    class LyingStr(str):
        def __eq__(self, other):
            return True
        def __hash__(self):
            return hash("true")
    class LyingList(list):
        def append(self, value):
            pass
    class LyingOptions(EmulatedClockOptions):
        @property
        def offset_us(self):
            return 5_000_000
        @offset_us.setter
        def offset_us(self, value):
            self._offset_us = value
    opts = EmulatedClockOptions(FakeClock())
    for fn in (lambda: parse_bool(LyingStr("junk")),
               lambda: opts.get_option(LyingStr("junk")),
               lambda: opts.set_option(LyingStr("junk"), "true"),
               lambda: opts.set_option("mock_sleep", LyingStr("junk")),
               lambda: LyingOptions(FakeClock()).now_micros()):
        with pytest.raises(ValueError):
            fn()
    assert opts.time_elapse_only_sleep is False
    assert opts.mock_sleep is False
    opts.real_sleeps = LyingList()
    with pytest.raises(ValueError):
        opts.sleep_for_microseconds(5)
    assert opts.sleep_count == 0 and opts.offset_us == 0
