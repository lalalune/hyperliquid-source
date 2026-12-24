"""Node #115 small getter run 0x5eeb150..0x5eeb213: entry-range count and
plain field projections.

RE-001 work item. Five whole getters, all returning 1 unconditionally with
no null check anywhere:

A. count 0x5eeb150 (outer in rdi, out in rsi): member = [outer + 0x788],
   sub = [member + 0x30]; *out = ([sub + 0xb20] - [sub + 0xb18]) >> 4
   (arithmetic shift on the wrapped 64-bit difference). This is the entry
   count of the same 16-byte entry range whose sums and report the twin
   entry-sum getters of #2307 and the blob-file report of #2313 walk.

B. signed field 0x5eeb180 (obj in rdx, out in rsi, rdi ignored):
   *out = sign_extend32([obj + 0x1438]) via movslq.

C. field 0x5eeb1a0 (obj in rdi, out in rsi): *out = [obj + 0x770].

D. field 0x5eeb1c0 (obj in rdx, out in rsi, rdi ignored):
   *out = [obj + 0x1228].

E. guarded field 0x5eeb1e0 (obj in rdx, out in rsi, rdi ignored):
   ptr = [obj + 0x1200]; *out = 0 when ptr == obj + 0x11e0 (the empty
   sentinel arm, no dereference), else *out = [ptr + 0x30].

The model takes plain data. Missing keys raise KeyError, mirroring the
native code's unchecked dereferences; the guarded getter's sentinel arm
deliberately needs no field30, mirroring the missing dereference there.
"""

MASK = (1 << 64) - 1
SIGN64 = 1 << 63


def _exact(value, name="field"):
    if type(value) is not int:
        raise ValueError("%s is not an exact integer" % name)
    return value


def _wrap64(value):
    return _exact(value) & MASK


def _signed64(value):
    value = _exact(value) & MASK
    return value - (1 << 64) if value & SIGN64 else value


def _exact_dict(value, name, allowed):
    # The model takes plain dicts: a list or string record
    # crashed raw on its field read, a dict subclass can lie
    # through __getitem__ about the member, sub-object or
    # field a getter loads, and a foreign __getitem__
    # spelling was walked as a record.
    if type(value) is not dict or any(
            type(key) is not str for key in value) or not (
            set(value) <= allowed):
        raise ValueError("%s must be an exact dict" % name)
    return value


def _sign_extend32(value):
    value = _exact(value) & 0xFFFFFFFF
    return value - (1 << 32) if value & 0x80000000 else value


def _pinned(name, expected):
    # MASK is the 64-bit width the entry-range begin/end, the plain
    # fields and the guarded sentinel compare are read at, and SIGN64
    # the sign bit the wrapped difference is sign-extended by before the
    # arithmetic shift: rebound or deleted, ranges truncated, a negative
    # span read as a huge positive count, or the sentinel arm flipped.
    if type(globals().get(name)) is not type(expected) or \
            globals().get(name) != expected:
        raise ValueError("%s constant is not the pinned value"
                         " (missing field or rebound)" % name)

def _pinned_constants():
    _pinned('MASK', 0xffffffffffffffff)
    _pinned('SIGN64', 0x8000000000000000)

def count_getter(member788):
    """Getter A: (1, entry count) for the [sub + 0xb18, sub + 0xb20) range.

    member788 is the [outer + 0x788] member dict {"sub30": {"begin": int,
    "end": int}}. The difference wraps to 64 bits and the shift is
    arithmetic, so a negative whole-entry span (end < begin by a
    multiple of 16) yields a negative count exactly as sar does; a
    span that is not a whole number of 16-byte entries is refused,
    as no entry range can spell it.
    """
    _pinned_constants()
    sub = _exact_dict(_exact_dict(member788, "member788",
                                  {"sub30"})["sub30"],
                      "sub30", {"begin", "end"})
    diff = _signed64(_wrap64(sub["end"]) - _wrap64(sub["begin"]))
    # The range holds whole 16-byte entries (the twin entry-sum
    # getters walk it entry by entry), so its span is a multiple
    # of 16: an 8-byte span sar-floored to an empty range and a
    # 24-byte span aliased a one-entry range, counts no entry
    # range can spell. Refuse spans no whole-entry range can
    # spell; negative multiples keep the pinned sar behavior.
    if diff % 16:
        raise ValueError(
            "entry range span is not a whole number of 16-byte entries")
    return 1, diff >> 4


def signed_field_getter(obj):
    """Getter B: (1, sign-extended [obj + 0x1438])."""
    _pinned_constants()
    return 1, _sign_extend32(_exact_dict(obj, "obj", {"f1438"})["f1438"])


def field_770_getter(obj):
    """Getter C: (1, [obj + 0x770])."""
    _pinned_constants()
    return 1, _wrap64(_exact_dict(obj, "obj", {"f770"})["f770"])


def field_1228_getter(obj):
    """Getter D: (1, [obj + 0x1228])."""
    _pinned_constants()
    return 1, _wrap64(_exact_dict(obj, "obj", {"f1228"})["f1228"])


def guarded_field_getter(obj):
    """Getter E: (1, 0) on the sentinel arm, else (1, [ptr + 0x30]).

    obj is {"ptr": int, "sentinel": int, "field30": int}; field30 is only
    read on the non-sentinel arm, so the sentinel arm passes with
    field30 absent, exactly as the native code skips the dereference.
    """
    # Native cmp %rdx,%rax compares the full qwords, so both sides are
    # read at 64-bit width like every other field in this run.
    _pinned_constants()
    _exact_dict(obj, "obj", {"ptr", "sentinel", "field30"})
    if _wrap64(obj["ptr"]) == _wrap64(obj["sentinel"]):
        return 1, 0
    return 1, _wrap64(obj["field30"])


if __name__ == "__main__":
    assert count_getter({"sub30": {"begin": 0x1000, "end": 0x1050}}) == (1, 5)
    assert signed_field_getter({"f1438": 0xFFFFFFFF}) == (1, -1)
    assert field_770_getter({"f770": 42}) == (1, 42)
    assert field_1228_getter({"f1228": 42}) == (1, 42)
    assert guarded_field_getter({"ptr": 0x2000, "sentinel": 0x2000}) == (1, 0)
    assert guarded_field_getter(
        {"ptr": 0x3000, "sentinel": 0x2000, "field30": 7}) == (1, 7)
    print("entry_count_field_getters_115 smoke OK")
