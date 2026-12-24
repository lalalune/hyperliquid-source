"""Tests for the node #115 error-wrap dispatch model
(tools/error_wrap_dispatch_50df400_115.py, RE-001 work item
RE-001-error-wrap-dispatch-50df400-115). Each check counts;
the run prints "<n> checks pass" on success.

Expectations are target-grounded, read from the
whole-function excerpt in the packet: the descriptor the
routine builds for its wrap callee, the sign-bit-flip
discriminant with its default of 4, the immediate return
for discriminants 1..3, the discriminant-0 drop of the
+0x10 payload word, and the GOT-resolved tagged drop of
the +0x08 payload word everywhere else (except tag 0,
which drops nothing).
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from error_wrap_dispatch_50df400_115 import (  # noqa: E402
    DESCRIPTOR_FN,
    DESCRIPTOR_ID,
    DESCRIPTOR_THUNK,
    build_descriptor,
    discriminant,
    error_wrap,
)

CHECKS = [0]

MEM_SIZE = 0x10000
OUT = 0x2000
VALUE = 0x4000
WORD_A = 0xAAAAAAAAAAAAAAAA
WORD_B = 0xBBBBBBBBBBBBBBBB
SIGN = 0x8000000000000000


def check(condition, label):
    assert condition, label
    CHECKS[0] += 1


class Env:
    """Recording callee environment: wrap answers a preset
    result; all four callees log their arguments in order."""

    def __init__(self, result):
        self.result = result
        self.events = []
        self.fail_wrap = False

    def wrap(self, desc_id, descriptor):
        self.events.append(("wrap", desc_id, descriptor))
        if self.fail_wrap:
            raise RuntimeError("wrap failed")
        return self.result

    def drop_b(self, word):
        self.events.append(("drop_b", word))

    def drop_tagged(self, word, tag, zero):
        self.events.append(("drop_tagged", word, tag, zero))

    def cleanup(self, value):
        self.events.append(("cleanup", value))


def wr64(mem, addr, value):
    mem[addr:addr + 8] = (value & 0xFFFFFFFFFFFFFFFF).to_bytes(8, "little")


def run(tag, result=0x1234, word_a=WORD_A, word_b=WORD_B):
    mem = bytearray(MEM_SIZE)
    wr64(mem, VALUE, tag)
    wr64(mem, VALUE + 0x08, word_a)
    wr64(mem, VALUE + 0x10, word_b)
    env = Env(result)
    out = error_wrap(mem, OUT, VALUE, env)
    return out, env, mem


def main():
    # -- The descriptor handed to the wrap callee. --
    check(build_descriptor(OUT, VALUE)
          == (OUT, DESCRIPTOR_THUNK, VALUE, DESCRIPTOR_FN),
          "descriptor words in order")
    check(DESCRIPTOR_ID == 0x44E417, "descriptor id constant")
    check(DESCRIPTOR_THUNK == 0x5616320, "descriptor thunk constant")
    check(DESCRIPTOR_FN == 0x5C3F000, "descriptor fn constant")

    # -- The discriminant computation (unit level). --
    check(discriminant(0) == 4, "disc(0) is the default 4")
    check(discriminant(1) == 4, "disc(1) is the default 4")
    check(discriminant(0x7FFFFFFFFFFFFFFF) == 4,
          "disc(largest positive) is the default 4")
    check(discriminant(SIGN) == 0, "disc(sign bit alone) is 0")
    check(discriminant(SIGN | 1) == 1, "disc(sign|1) is 1")
    check(discriminant(SIGN | 2) == 2, "disc(sign|2) is 2")
    check(discriminant(SIGN | 3) == 3, "disc(sign|3) is 3")
    check(discriminant(SIGN | 4) == 4, "disc(sign|4) is 4")
    check(discriminant(0xFFFFFFFFFFFFFFFF) == 0x7FFFFFFFFFFFFFFF,
          "disc(all ones) flips the sign bit only")

    # -- Discriminants 1..3: wrap result returned, no drop,
    #    payload words never read (zero words would still
    #    return cleanly). --
    for tag in (SIGN | 1, SIGN | 2, SIGN | 3):
        out, env, _mem = run(tag)
        check(out == 0x1234, "disc 1..3 returns the wrap result")
        check(env.events == [("wrap", DESCRIPTOR_ID,
                              (OUT, DESCRIPTOR_THUNK, VALUE,
                               DESCRIPTOR_FN))],
              "disc 1..3 makes no drop call")

    # -- Discriminant 0: the +0x10 payload word is dropped
    #    by value, the +0x08 word is not touched. --
    out, env, _mem = run(SIGN)
    check(out == 0x1234, "disc 0 returns the wrap result")
    check(env.events[1:] == [("drop_b", WORD_B)],
          "disc 0 drops the +0x10 word by value")

    # -- Tag 0: discriminant 4 by default, but the explicit
    #    zero test returns before any drop. --
    out, env, _mem = run(0)
    check(out == 0x1234, "tag 0 returns the wrap result")
    check(len(env.events) == 1, "tag 0 makes no drop call")

    # -- Positive nonzero tags: discriminant 4, tagged drop
    #    of the +0x08 word with (word, tag, 0). --
    for tag in (1, 2, 3, 4, 0x7FFFFFFFFFFFFFFF):
        out, env, _mem = run(tag)
        check(env.events[1:] == [("drop_tagged", WORD_A, tag, 0)],
              "positive tag drops the +0x08 word as tagged")

    # -- Negative tags with discriminant >= 4 take the same
    #    tagged drop (including sign|4, whose discriminant
    #    equals the positive default). --
    for tag in (SIGN | 4, SIGN | 5, 0xFFFFFFFFFFFFFFFF):
        out, env, _mem = run(tag)
        check(env.events[1:] == [("drop_tagged", WORD_A, tag, 0)],
              "disc >= 4 negative tag drops the +0x08 word")

    # -- The wrap result passes through verbatim, including
    #    zero and sign-bit values, on a drop path and on a
    #    plain path. --
    out, _env, _mem = run(SIGN, result=0)
    check(out == 0, "wrap result 0 passes through")
    out, _env, _mem = run(SIGN | 2, result=SIGN)
    check(out == SIGN, "wrap result with sign bit passes through")

    # -- The value itself is never written through: all 24
    #    bytes survive every path unchanged. --
    for tag in (0, 1, SIGN, SIGN | 1, SIGN | 4):
        _out, _env, mem = run(tag)
        check(bytes(mem[VALUE:VALUE + 24])
              == (tag.to_bytes(8, "little")
                  + WORD_A.to_bytes(8, "little")
                  + WORD_B.to_bytes(8, "little")),
              "value bytes unchanged")
    mem = bytearray(MEM_SIZE)
    wr64(mem, VALUE, SIGN)
    env = Env(0x1234)
    env.fail_wrap = True
    try:
        error_wrap(mem, OUT, VALUE, env)
        check(False, "throwing wrap propagates")
    except RuntimeError:
        check(True, "throwing wrap propagates")
    check(env.events == [
        ("wrap", DESCRIPTOR_ID, (OUT, DESCRIPTOR_THUNK, VALUE, DESCRIPTOR_FN)),
        ("cleanup", VALUE),
    ], "throwing wrap destroys the value, no drop call")

    # -- Exact words and in-memory reads: a bool tag/out/value
    # must not alias the word 1, a list-of-bytes memory is not
    # the documented bytearray, and a value pointer outside the
    # memory faults instead of reading as tag 0. --
    for label, fn in (
            ("bool tag", lambda: discriminant(True)),
            ("bool out", lambda: build_descriptor(True, VALUE)),
            ("bool value", lambda: build_descriptor(OUT, True)),
            ("list mem", lambda: error_wrap(
                list(bytearray(MEM_SIZE)), OUT, VALUE, Env(0))),
            ("value past memory", lambda: error_wrap(
                bytearray(MEM_SIZE), OUT, MEM_SIZE, Env(0))),
            ("negative value", lambda: error_wrap(
                bytearray(MEM_SIZE), OUT, -8, Env(0)))):
        try:
            fn()
        except ValueError:
            check(True, label + " refused")
        else:
            check(False, label + " refused")

    # Exact callees and wrap result: a non-callable wrap was
    # masked by the landing pad, a non-callable cleanup masked
    # the wrap's exception, a bool/string result spelled rax,
    # and a non-callable drop crashed raw on its arm. Drops an
    # arm never reaches stay unread.
    for label, mutate in (
            ("non-callable wrap", lambda e: setattr(e, "wrap", None)),
            ("non-callable cleanup",
             lambda e: setattr(e, "cleanup", None))):
        mem = bytearray(MEM_SIZE)
        wr64(mem, VALUE, 0)
        env = Env(0)
        mutate(env)
        try:
            error_wrap(mem, OUT, VALUE, env)
        except ValueError:
            check(True, label + " refused")
        else:
            check(False, label + " refused")
        check(env.events == [], label + " runs no callee")
    for bad_result in (True, 1.0, "result", None):
        mem = bytearray(MEM_SIZE)
        wr64(mem, VALUE, SIGN)
        env = Env(bad_result)
        try:
            error_wrap(mem, OUT, VALUE, env)
        except ValueError:
            check(True, "malformed wrap result refused")
        else:
            check(False, "malformed wrap result refused")
        check([e[0] for e in env.events] == ["wrap"],
              "malformed wrap result runs no drop")
    for tag, attr in ((SIGN, "drop_b"), (1, "drop_tagged")):
        mem = bytearray(MEM_SIZE)
        wr64(mem, VALUE, tag)
        env = Env(0)
        setattr(env, attr, None)
        try:
            error_wrap(mem, OUT, VALUE, env)
        except ValueError:
            check(True, "non-callable " + attr + " refused")
        else:
            check(False, "non-callable " + attr + " refused")
    # The wrap result is rax, a qword: wide and negative
    # spellings wrap modulo 2**64 instead of passing through
    # as integers the routine cannot return.
    out, _env, _mem = run(0, result=(1 << 64) + 5)
    check(out == 5, "wide wrap result wraps at qword width")
    out, _env, _mem = run(0, result=-1)
    check(out == 0xFFFFFFFFFFFFFFFF,
          "negative wrap result wraps at qword width")
    mem = bytearray(MEM_SIZE)
    wr64(mem, VALUE, SIGN | 1)
    env = Env(7)
    env.drop_b = None
    env.drop_tagged = None
    check(error_wrap(mem, OUT, VALUE, env) == 7,
          "unreached drops stay unread")

    # Descriptor setup (0x50df40a..0x50df433) precedes the LSDA-covered
    # wrap call at 0x50df438: a malformed `out` must be refused before
    # entering the try block so landing pad 0x50df49d (cleanup) never runs.
    for bad_out in (True, 1.5, "out", None):
        mem = bytearray(MEM_SIZE)
        wr64(mem, VALUE, SIGN)
        env = Env(0)
        try:
            error_wrap(mem, bad_out, VALUE, env)
        except ValueError:
            check(True, "malformed out %r refused" % (bad_out,))
        else:
            check(False, "malformed out %r accepted" % (bad_out,))
        check(env.events == [],
              "malformed out %r runs neither wrap nor cleanup" % (bad_out,))

    print("%d checks pass" % CHECKS[0])



def _pinned_constants_refused_0945():
    # SIGN_BIT rebound sent a discriminant 1..3 value down the drop
    # path, MASK64 rebound truncated the tag before the sign flip,
    # descriptor constants rebound handed the wrap callee a substituted
    # descriptor/id; any name deleted crashed raw. The names could be
    # rebound or deleted unchecked.
    import error_wrap_dispatch_50df400_115 as mod
    names = ('DESCRIPTOR_ID', 'DESCRIPTOR_THUNK', 'DESCRIPTOR_FN',
             'SIGN_BIT', 'MASK64')
    saved = {name: getattr(mod, name) for name in names}
    def refused():
        try:
            mod.discriminant(0x8000000000000001)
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
        mod.MASK64 = 0xffffffff
        try:
            refused()
        finally:
            mod.MASK64 = saved['MASK64']
        del mod.SIGN_BIT
        try:
            refused()
        finally:
            mod.SIGN_BIT = saved['SIGN_BIT']
    finally:
        for name, value in saved.items():
            setattr(mod, name, value)
    assert mod.discriminant(0x8000000000000001) == 1
    assert mod.discriminant(0x8000000100000001) == 0x100000001
    assert mod.discriminant(5) == 4
    assert mod.build_descriptor(0x2000, 0x4000) == (
        0x2000, 0x5616320, 0x4000, 0x5c3f000)
    assert mod.DESCRIPTOR_ID == 0x44e417

if __name__ == "__main__":
    _pinned_constants_refused_0945()
    main()
