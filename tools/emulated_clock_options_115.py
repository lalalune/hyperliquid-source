"""Model of node #115's EmulatedSystemClock options and time methods.

Evidence: research/work-items/RE-001-emulated-clock-options-115/.

The two option maps (0x6505960 "time_elapse_only_sleep", 0x6505920
"mock_sleep") hold one bool each, at object+0x48 and object+0x49.
The getters format the flag as "true"/"false"; the setters parse with
the bool parser 0x61d1480. Setting "time_elapse_only_sleep" writes
BOTH flags; setting "mock_sleep" writes only +0x49. SleepForMicroseconds
(slot 23) advances the emulated-time offset at +0x40 (microseconds)
when either flag is set, and performs the real sleep unless mock_sleep
is set. GetCurrentTime (slot 24) returns the stored time at +0x30
while time_elapse_only_sleep is set, else delegates to the wrapped
clock. NowMicros/NowNanos return the wrapped clock's value plus the
+0x40 offset (x1000 for nanos) when the flag is clear, else just the
offset. GetCurrentTime returns the stored +0x30 time (emulating) or
the wrapped clock's value (delegating), plus the +0x40 offset
converted from microseconds to whole seconds (division by 1,000,000)
when the Status is kOk -- the binary's 0x6025f92..0x6025fae tail
(magic-multiply idiom) applies to both paths.
"""


def _getattr_strict(value, name, *args):
    """getattr(value, name[, default]) refusing an empty computed name.

    A computed attribute name that silently collapsed to "" never
    identifies a real attribute: getattr(obj, "", default) returns
    the default, indistinguishable from a legitimately missing
    attribute, so a stripped field name or empty marker is masked
    as "absent" and surfaces far downstream. Reject an empty str
    name; every other call delegates unchanged, including the
    optional default.
    """
    if isinstance(name, str) and not name:
        raise ValueError("getattr name is empty; refusing silent default on %r" % (value,))
    return getattr(value, name, *args)



def _flag(value, name):
    # A bool member byte: bool or exact byte, never a float spelling.
    if type(value) is bool:
        return value
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return (value & 0xFF) != 0


def _i32(value, name):
    # A signed 32-bit int parameter (movslq %esi,%rax at 0x6025b70).
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    value &= 0xFFFFFFFF
    return value - (1 << 32) if value >= (1 << 31) else value


def _u32(value, name):
    # An unsigned 32-bit dword counter (lock addl $0x1,0x38(%rdi) at 0x6025b44).
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value & 0xFFFFFFFF


def _i64(value, name):
    # A signed 64-bit time/offset field, wrapping at qword width.
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    value &= (1 << 64) - 1
    return value - (1 << 64) if value >= (1 << 63) else value


def _u64(value, name):
    # An unsigned 64-bit time counter (NowMicros 0x60259e0 / NowNanos 0x60259a0).
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value & ((1 << 64) - 1)


def parse_bool(text):
    """Mirror of the bool parser 0x61d1480.

    Accepts exactly "true"/"1" (True) and "false"/"0" (False). Any
    other spelling throws in the binary (shared throw block at
    0x61d1437); here it raises ValueError.
    """
    # Exact str only: tuple membership falls back to the operand's
    # reflected __eq__, so an object answering True to every
    # comparison parsed as "true" without spelling it, and a str
    # subclass could do the same.
    if type(text) is str and text in ("true", "1"):
        return True
    if type(text) is str and text in ("false", "0"):
        return False
    raise ValueError(f"not a bool spelling: {text!r}")


def format_bool(flag):
    """Mirror of the bool getters 0x6025e50 / 0x6026100."""
    return "true" if _flag(flag, "flag") else "false"


def _callee(wrapped, name):
    # A wrapped-clock method the taken arm needs must exist and be
    # callable, refused before any state store: a missing one
    # crashed raw with AttributeError after the sleep count/offset
    # had already advanced.
    fn = _getattr_strict(wrapped, name, None)
    if not callable(fn):
        raise ValueError("wrapped clock %s callee is required" % name)
    return fn


def _div_1e6(value):
    """Signed division by 1,000,000 truncating toward zero.

    Mirrors the magic-multiply idiom at 0x6025f92..0x6025fab
    (magic 0x431bde82d7b634db, sar 0x12, sign correction).
    """
    q = abs(value) // 1_000_000
    return -q if value < 0 else q


class EmulatedClockOptions:
    """The EmulatedSystemClock's two options plus its time state.

    ``wrapped`` is the wrapped clock: an object with ``now_micros()``,
    ``now_nanos()``, ``sleep_for_microseconds(us)`` and
    ``get_current_time()``. ``stored_time`` is the +0x30 value the
    ctor seeds from the wrapped clock's GetCurrentTime.
    """

    def __init__(self, wrapped, stored_time=0x4FB647D0,
                 time_elapse_only_sleep=False, mock_sleep=False):
        self.wrapped = wrapped
        self.stored_time = _i64(stored_time, "stored time")
        self.time_elapse_only_sleep = _flag(
            time_elapse_only_sleep, "time_elapse_only_sleep")
        self.mock_sleep = _flag(mock_sleep, "mock_sleep")
        self.offset_us = 0          # object+0x40, microseconds
        self.sleep_count = 0        # object+0x38
        self.real_sleeps = []       # durations actually slept (for tests)

    def get_option(self, name):
        # The option name is exact text: an equality-spoofing
        # operand matched the first comparison and read that flag.
        if type(name) is not str:
            raise KeyError(name)
        if name == "time_elapse_only_sleep":
            return format_bool(self.time_elapse_only_sleep)
        if name == "mock_sleep":
            return format_bool(self.mock_sleep)
        raise KeyError(name)

    def set_option(self, name, value):
        if type(name) is not str:
            raise KeyError(name)
        if name == "time_elapse_only_sleep":
            # Map lookup (0x6505960) precedes setter 0x6026ba0 -> parse_bool 0x61d1480.
            parsed = parse_bool(value)
            # Setter 0x6026ba0 writes BOTH +0x48 and +0x49.
            self.time_elapse_only_sleep = parsed
            self.mock_sleep = parsed
        elif name == "mock_sleep":
            # Map lookup (0x6505920) precedes setter 0x6026ad0 -> parse_bool 0x61d1480.
            parsed = parse_bool(value)
            # Setter 0x6026ad0 writes +0x49 only.
            self.mock_sleep = parsed
        else:
            raise KeyError(name)

    def sleep_for_microseconds(self, duration_us):
        """Mirror of slot 23 (0x6025b40)."""
        # Validate every field before the count/offset stores or the
        # real sleep, so a refused spelling changes nothing.
        # 0x6025b70 sign-extends 32-bit int micros (%esi -> %rax) before
        # lock add %rax,0x40(%rdi), and the tail-jump passes %esi unchanged.
        duration_us = _i32(duration_us, "duration")
        mock = _flag(self.mock_sleep, "mock_sleep")
        elapse = _flag(self.time_elapse_only_sleep,
                       "time_elapse_only_sleep")
        offset = _i64(self.offset_us, "offset")
        # 0x6025b44 executes `lock addl $0x1,0x38(%rdi)` (32-bit dword).
        count = _u32(self.sleep_count, "sleep count")
        # The real-sleep arm needs its callee and the exact
        # real_sleeps list before the count/offset stores, so a
        # refused spelling strands no side effect; the mock arm
        # reads neither.
        real_sleep = None
        if not mock:
            real_sleep = _callee(self.wrapped,
                                 "sleep_for_microseconds")
            if type(self.real_sleeps) is not list:
                raise ValueError("real_sleeps must be an exact list")
        self.sleep_count = _u32(count + 1, "sleep count")
        if mock or elapse:
            self.offset_us = _i64(offset + duration_us, "offset")
        if not mock:
            real_sleep(duration_us)
            self.real_sleeps.append(duration_us)

    def get_current_time(self):
        """Mirror of slot 24 (0x6025eb0).

        Base value: the stored +0x30 time while emulating, else the
        wrapped clock's value. Both paths then add the +0x40 offset
        converted from microseconds to whole seconds (signed division
        by 1,000,000, truncating toward zero) when the Status is kOk
        -- the binary skips the add on an error Status (jne 0x6025f03).
        The model assumes kOk throughout (the wrapped clock never
        fails here).
        """
        # Validate the offset before the delegating call, so a
        # refused field cannot strand the wrapped clock's read.
        offset = _i64(self.offset_us, "offset")
        if _flag(self.time_elapse_only_sleep, "time_elapse_only_sleep"):
            base = _i64(self.stored_time, "stored time")
        else:
            base = _i64(_callee(self.wrapped, "get_current_time")(),
                        "current time")
        return _i64(base + _div_1e6(offset), "current time")

    def now_micros(self):
        """Mirror of slot 19 (0x60259e0, returns uint64_t)."""
        offset = _i64(self.offset_us, "offset")
        base = 0 if _flag(self.time_elapse_only_sleep,
                          "time_elapse_only_sleep") else _u64(
                              _callee(self.wrapped, "now_micros")(),
                              "now micros")
        return _u64(base + offset, "now micros")

    def now_nanos(self):
        """Mirror of slot 20 (0x60259a0, returns uint64_t)."""
        offset = _i64(self.offset_us, "offset")
        base = 0 if _flag(self.time_elapse_only_sleep,
                          "time_elapse_only_sleep") else _u64(
                              _callee(self.wrapped, "now_nanos")(),
                              "now nanos")
        return _u64(base + offset * 1000, "now nanos")
