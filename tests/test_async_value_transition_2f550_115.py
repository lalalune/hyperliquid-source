"""Tests for the node #115 value transition model (0x5a2f550).

Target-grounded expectations: the four jump-table states, the
zero-value arm, the helper arm with its tag-gated counted-field
release and its flag-selected destructor, the forwarded second
argument, and the two resume guards. Run from the repository
root:

    python3 tests/test_async_value_transition_2f550_115.py
"""

import math
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from async_value_transition_2f550_115 import (
    ARC_DTOR_FLAG_CLEAR, ARC_DTOR_FLAG_SET, CLEANUP_SLOT,
    COPY_OFFSET, FIELD28_OFFSET, FLAG_OFFSET, GLOBAL_CELL,
    GLOBAL_CELL_VALUE, GUARD_COMPLETION, GUARD_MESSAGE_COMPLETION,
    GUARD_MESSAGE_PANICKING, GUARD_PANICKING, HELPER, JUMP_TABLE,
    RELEASE, ROUTINE, SLOT_OFFSET, STATE_OFFSET, TABLE_TARGETS,
    TAG_OFFSET, VALUE_OFFSET, CleanupPanic, Env, transition)
import async_value_transition_2f550_115 as tool

CHECKS = []


def check(name, condition):
    if not condition:
        raise AssertionError("failed: %s" % name)
    CHECKS.append(name)


def run(env, helper, arg="ctx"):
    events = []
    outcome = transition(env, helper, arg, events)
    return outcome, events


def helper_true(env, arg, events):
    events.append("helper saw arg %r" % (arg,))
    return 1


def helper_false(env, arg, events):
    return 0


def helper_false_tag3(env, arg, events):
    env.tag = 3
    return 0


def test_exception_paths():
    # Helper returns are tested in AL. The high bits cannot keep a slot live.
    for al, state, count in ((0x100, 1, 0), (0x101, 3, 1)):
        env = Env(state=3, tag=3)
        result, _ = run(env, lambda *_: al)
        check("helper byte", (result, env.state, env.arc_count)
              == (("returned", al & 1), state, count))

    # Both guard calls lie entirely in the no-pad range. A second resume
    # after completion must still hit the completion guard.
    for state, message in ((0x101, GUARD_MESSAGE_COMPLETION),
                           (0x102, GUARD_MESSAGE_PANICKING)):
        env = Env(state=state, tag=3)
        for _ in range(2):
            result, events = run(env, helper_false)
            check("no guard cleanup", result == ("unwind", message)
                  and len(events) == 1 and env.state == state and env.arc_count == 1)

    for tag in (0, 1, 2, 4, 0x103):
        for count in (0, 1, 2, (1 << 64) + 1):
            env = Env(value=1.0, tag=3, arc_count=count)
            events, drops = [], []
            error = RuntimeError("helper")

            def helper(obj, arg, log):
                check("initial tag clear", obj.tag == 0)
                obj.tag = tag
                raise error

            try:
                transition(env, helper, None, events, on_drop=drops.append)
            except RuntimeError as exc:
                check("helper exception identity", exc is error)
            else:
                raise AssertionError("helper failure lost")
            expected = count if tag != 0x103 else (count - 1) % (1 << 64)
            order = [] if tag != 0x103 else (
                [ARC_DTOR_FLAG_CLEAR, RELEASE] if expected == 0 else [RELEASE])
            check("post-helper tag gates slot cleanup",
                  drops == order and env.arc_count == expected
                  and env.state == 2 and events[-1] == "state := 2; resume unwind")

    # A second exception during cleanup takes action 1 before either store.
    for flag, dtor in ((0x100, ARC_DTOR_FLAG_CLEAR), (0x101, ARC_DTOR_FLAG_SET)):
        for helper_fails, failures, panic_site in (
                (False, {dtor}, None),
                (False, {RELEASE}, None),
                (False, {dtor, RELEASE}, 0x5A2F629),
                (True, {dtor}, 0x5A2F65B),
                (True, {RELEASE}, 0x5A2F65B),
                (True, {dtor, RELEASE}, 0x5A55EDC)):
            env = Env(state=3, flag=flag, tag=3)
            events, drops = [], []

            def verdict(*_):
                if helper_fails:
                    raise RuntimeError("helper")
                return 0

            def record(addr):
                drops.append((addr, env.arc_count, env.state))
                if addr in failures:
                    raise RuntimeError(addr)

            try:
                transition(env, verdict, None, events, on_drop=record)
            except CleanupPanic:
                check("terminal panic pad", panic_site is not None and env.state == 3
                      and events[-1] == "cleanup panic 0x1680cab at %#x" % panic_site)
            except RuntimeError as exc:
                check("resume first exception", panic_site is None
                      and exc.args[0] in failures and env.state == 2)
            else:
                raise AssertionError("drop failure lost")
            check("release exactly once before store",
                  drops == [(dtor, 0, 3), (RELEASE, 0, 3)])


def test_duration_unwind():
    import async_duration_step_2f760_115 as duration

    for nested in (False, True):
        env = Env(state=3, tag=3)
        events = []

        def fail(event):
            if nested or event[0] == "predicate":
                raise RuntimeError(event[0])

        def helper(obj, arg, log):
            slot = duration.StepObject(obj.tag)
            try:
                return duration.step(slot, False, on_call=fail)[0]
            finally:
                obj.tag = slot.tag

        try:
            transition(env, helper, None, events)
        except duration.CleanupPanic:
            check("terminal helper panic bypasses caller cleanup",
                  nested and len(events) == 1 and env.tag == env.state == 3)
        except RuntimeError as exc:
            check("duration step poisons before caller examines tag",
                  not nested and exc.args == ("predicate",)
                  and env.tag == env.state == 2 and env.arc_count == 1)
        else:
            raise AssertionError("duration failure lost")


def test_shared_release_unwind():
    from shared_release_52490_115 import Cell, release

    for failures in ({"callback"}, {"first", "callback"}):
        env = Env(state=3, tag=3, arc_count=2)
        cell = Cell(0, 1, callback_table=0x20)
        trace = []

        def on_drop(target):
            check("release entry", target == RELEASE)
            release(cell, trace, fail=failures)

        try:
            transition(env, helper_false, None, [], on_drop=on_drop)
        except CleanupPanic:
            check("callee terminal panic", len(failures) == 2 and env.state == 3)
        except RuntimeError:
            check("tail callback escape", len(failures) == 1 and env.state == 2)
        else:
            raise AssertionError("shared release failure lost")
        check("one decrement in each frame", cell.refcount == 0 and env.arc_count == 1)


def test_read_fields_must_be_exact_ints():
    bad = (True, 1.0, "1", None)
    # State byte: bool must not alias the completion guard.
    for value in bad:
        env = Env(state=value)
        try:
            run(env, helper_true)
        except ValueError:
            pass
        else:
            raise AssertionError("state %r accepted" % (value,))
    check("malformed state refused", True)
    # Helper verdict is AL: bool/float/str/None refused, state kept.
    for value in bad:
        env = Env(state=3, tag=3)
        try:
            run(env, lambda *_: value)
        except ValueError:
            pass
        else:
            raise AssertionError("verdict %r accepted" % (value,))
        check("malformed verdict refused unread drop",
              env.state == 3 and env.arc_count == 1)
    # Tag byte on the false arm; flag/arc only once tag reads 3.
    for value in bad:
        env = Env(state=3, tag=value)
        try:
            run(env, helper_false)
        except ValueError:
            pass
        else:
            raise AssertionError("tag %r accepted" % (value,))
        check("malformed tag refused", env.arc_count == 1)
        for field in ("flag", "arc_count"):
            env = Env(state=3, tag=3)
            setattr(env, field, value)
            try:
                run(env, helper_false)
            except ValueError:
                pass
            else:
                raise AssertionError("%s %r accepted" % (field, value))
    check("malformed flag/arc refused", True)
    # The binary64 value on the state-0 arm: int/bool/str/None
    # spellings refuse before the copy write, so the env is
    # untouched (0 and False would compare equal to 0.0).
    for value in (0, False, "0.0", None):
        env = Env(value=value)
        try:
            run(env, helper_true)
        except ValueError:
            pass
        else:
            raise AssertionError("value %r accepted" % (value,))
        check("malformed value refused unwritten",
              env.state == 0 and env.copy is None and env.slot is None)
    # Unread arms: verdict-true never reads tag/flag/arc, a
    # non-3 tag never reads flag/arc, guards never read tag.
    env = Env(state=3, tag="x", flag=None, arc_count=1.0)
    outcome, _ = run(env, helper_true)
    check("true arm leaves drop fields unread",
          outcome == ("returned", 1) and env.state == 3)
    env = Env(state=3, tag=2, flag=True, arc_count="x")
    outcome, _ = run(env, helper_false)
    check("non-3 tag leaves flag/arc unread",
          outcome == ("returned", 0) and env.state == 1)
    env = Env(state=1, tag=None)
    outcome, _ = run(env, helper_false)
    check("guard leaves tag unread",
          outcome == ("unwind", GUARD_MESSAGE_COMPLETION))


def test_env_and_events_must_be_exact():
    # A subclass/duck env can fake field reads and swallow the
    # state/copy stores; a list subclass can swallow appends.
    # Both must refuse before any write or helper call, and a
    # tuple/str log must not crash after the copy write.
    class SneakyEnv(Env):
        @property
        def state(self):
            return 0

        @state.setter
        def state(self, value):
            pass

    class Duck:
        value = 0.0
        copy = None
        slot = None
        flag = 0
        arc_count = 1
        tag = 0
        state = 0

    class SneakyEvents(list):
        def append(self, item):
            pass

    calls = []

    def helper(env, arg, events):
        calls.append(arg)
        return 1

    for bad_env in (SneakyEnv(value=0.0), Duck(), None, "env"):
        try:
            transition(bad_env, helper, "ctx", [])
        except ValueError:
            pass
        else:
            raise AssertionError("env %r accepted" % (bad_env,))
    check("non-exact env refused", calls == [])
    for bad_events in (SneakyEvents(), (), "x", None):
        env = Env(value=0.0)
        try:
            transition(env, helper, "ctx", bad_events)
        except ValueError:
            pass
        else:
            raise AssertionError("events %r accepted" % (bad_events,))
        check("non-exact events refused unwritten",
              env.state == 0 and env.copy is None
              and env.slot is None)
    check("non-exact events refused before helper", calls == [])
    env = Env(value=0.0)
    outcome, events = run(env, helper_true)
    check("exact env/events still transition",
          outcome == ("returned", 0) and env.state == 1
          and env.copy == 0.0 and len(events) == 2)



def test_pinned_constants_refused_0045():
    # HELPER/CLEANUP_SLOT/ARC_DTOR_FLAG_*/RELEASE=0 spelled
    # that effect callee 0; GLOBAL_CELL/GUARD_*=0 spelled
    # the guard call at cell/callee 0; an empty guard
    # message unwound with no text.
    def boom(env, arg, events):
        raise RuntimeError("helper boom")

    saved = {name: getattr(tool, name) for name in (
        'HELPER', 'CLEANUP_SLOT', 'ARC_DTOR_FLAG_SET',
        'ARC_DTOR_FLAG_CLEAR', 'RELEASE', 'GLOBAL_CELL',
        'GUARD_COMPLETION', 'GUARD_PANICKING',
        'GUARD_MESSAGE_COMPLETION', 'GUARD_MESSAGE_PANICKING')}
    try:
        for field, bad, call in (
                ('HELPER', 0, lambda: run(
                    Env(state=3, tag=0), helper_true)),
                ('CLEANUP_SLOT', 0, lambda: run(
                    Env(state=3, tag=0), boom)),
                ('ARC_DTOR_FLAG_SET', 0, lambda: run(
                    Env(state=3, tag=3, flag=1, arc_count=1),
                    helper_false)),
                ('ARC_DTOR_FLAG_CLEAR', 0, lambda: run(
                    Env(state=3, tag=3, flag=0, arc_count=1),
                    helper_false)),
                ('RELEASE', 0, lambda: run(
                    Env(state=3, tag=3, flag=0, arc_count=1),
                    helper_false)),
                ('GLOBAL_CELL', 0, lambda: run(
                    Env(state=1), helper_true)),
                ('GUARD_COMPLETION', 0, lambda: run(
                    Env(state=1), helper_true)),
                ('GUARD_MESSAGE_COMPLETION', '', lambda: run(
                    Env(state=1), helper_true)),
                ('GUARD_PANICKING', 0, lambda: run(
                    Env(state=2), helper_true)),
                ('GUARD_MESSAGE_PANICKING', '', lambda: run(
                    Env(state=2), helper_true))):
            setattr(tool, field, bad)
            try:
                try:
                    call()
                except ValueError as exc:
                    check("tampered %s refused 0045" % field,
                          "not the pinned value" in str(exc))
                else:
                    check("tampered %s refused 0045" % field, False)
            finally:
                setattr(tool, field, saved[field])
    finally:
        for name, value in saved.items():
            setattr(tool, name, value)
    outcome, events = run(Env(state=1), helper_true)
    check("intact completion guard 0045",
          outcome == ("unwind", GUARD_MESSAGE_COMPLETION)
          and any("%#x" % GUARD_COMPLETION in e for e in events))
    outcome, events = run(
        Env(state=3, tag=3, flag=1, arc_count=1), helper_false)
    check("intact destructor/release 0045",
          outcome == ("returned", 0)
          and any("%#x" % ARC_DTOR_FLAG_SET in e for e in events)
          and any("%#x" % RELEASE in e for e in events))

def main():
    check("routine address", ROUTINE == 0x5A2F550)
    check("jump table", JUMP_TABLE == 0x938F54)
    check("table targets", TABLE_TARGETS == (0x5A2F571, 0x5A2F60E,
                                             0x5A2F601, 0x5A2F597))
    check("offsets", (VALUE_OFFSET, COPY_OFFSET, SLOT_OFFSET,
                      FLAG_OFFSET, TAG_OFFSET, STATE_OFFSET)
          == (0x0, 0x8, 0x10, 0x18, 0x88, 0x90))
    check("field28 offset", FIELD28_OFFSET == 0x28)
    check("helper", HELPER == 0x5A2F760)
    check("release", RELEASE == 0x5A52490)
    check("cleanup slot callee", CLEANUP_SLOT == 0x5A55E70)
    check("guards", (GUARD_COMPLETION, GUARD_PANICKING)
          == (0x1681E60, 0x1681E80))
    check("global cell", (GLOBAL_CELL, GLOBAL_CELL_VALUE)
          == (0x64B8130, 0x4326C1))
    check("dtors", (ARC_DTOR_FLAG_SET, ARC_DTOR_FLAG_CLEAR)
          == (0x5CE8DA0, 0x5CE86D0))

    # 1. State 0, value +0.0: copy is written, helper is not
    # called, state becomes 1, return 0.
    env = Env(value=0.0)
    outcome, events = run(env, helper_true)
    check("zero returns 0", outcome == ("returned", 0))
    check("zero state 1", env.state == 1)
    check("zero copy written", env.copy == 0.0)
    check("zero slot untouched", env.slot is None)
    check("zero helper not called",
          not any("helper" in e and "called" in e for e in events))

    # 2. State 0, value -0.0 compares equal to 0.0: same arm.
    env = Env(value=-0.0)
    outcome, events = run(env, helper_true)
    check("minus zero returns 0", outcome == ("returned", 0)
          and env.state == 1)

    # 3. State 0, NaN is unordered: takes the value arm.
    env = Env(value=math.nan)
    outcome, events = run(env, helper_true)
    check("nan takes value arm", outcome == ("returned", 1)
          and env.state == 3)
    check("nan slot written", math.isnan(env.slot))

    # 4. State 0, nonzero, helper true: slot and copy written,
    # tag cleared before the helper runs, state 3, return 1,
    # second argument forwarded unchanged.
    seen = {}

    def spy_helper(env, arg, events):
        seen["tag_at_call"] = env.tag
        seen["arg"] = arg
        return 1

    env = Env(value=2.5, tag=9)
    outcome, events = run(env, spy_helper, arg="CTX-7")
    check("true returns 1", outcome == ("returned", 1))
    check("true state 3", env.state == 3)
    check("true copy and slot", env.copy == 2.5 and env.slot == 2.5)
    check("tag cleared before helper", seen["tag_at_call"] == 0)
    check("second argument forwarded", seen["arg"] == "CTX-7")

    # 5. State 0, helper false, tag stays clear: no release,
    # state 1, return 0.
    env = Env(value=2.5, arc_count=1)
    outcome, events = run(env, helper_false)
    check("false returns 0", outcome == ("returned", 0))
    check("false state 1", env.state == 1)
    check("false no release",
          not any("release field" in e for e in events)
          and env.arc_count == 1)

    # 6. State 0, helper false and the helper leaves tag 3:
    # counter 2 -> 1 (no destructor), field +0x28 released.
    env = Env(value=2.5, arc_count=2, flag=1)
    outcome, events = run(env, helper_false_tag3)
    check("tag3 returns 0", outcome == ("returned", 0))
    check("tag3 counter decremented", env.arc_count == 1)
    check("tag3 no destructor",
          not any("destructor" in e for e in events))
    check("tag3 field28 released",
          any("release field +0x28" in e for e in events))

    # 7. Counter reaching zero calls the flag-selected
    # destructor: flag set -> 0x5ce8da0, flag clear -> 0x5ce86d0.
    env = Env(value=2.5, arc_count=1, flag=1)
    _o, events = run(env, helper_false_tag3)
    check("dtor flag set",
          any("%#x" % ARC_DTOR_FLAG_SET in e for e in events))
    env = Env(value=2.5, arc_count=1, flag=0)
    _o, events = run(env, helper_false_tag3)
    check("dtor flag clear",
          any("%#x" % ARC_DTOR_FLAG_CLEAR in e for e in events))

    # 8. State 3: no copy, no tag clear; the helper sees the
    # tag as stored, and a true verdict keeps state 3.
    seen = {}

    def spy3(env, arg, events):
        seen["tag_at_call"] = env.tag
        return 1

    env = Env(value=9.0, tag=7, state=3)
    env.slot = 4.5
    outcome, events = run(env, spy3)
    check("state3 returns 1", outcome == ("returned", 1))
    check("state3 stays 3", env.state == 3)
    check("state3 no copy", env.copy is None)
    check("state3 tag not cleared", seen["tag_at_call"] == 7)
    check("state3 slot untouched", env.slot == 4.5)

    # 9. State 3, helper false with tag 3: releases run and the
    # state becomes 1.
    env = Env(value=9.0, arc_count=1, flag=0, tag=3, state=3)
    outcome, events = run(env, helper_false)
    check("state3 false returns 0", outcome == ("returned", 0))
    check("state3 false state 1", env.state == 1)
    check("state3 false released",
          any("destructor" in e for e in events))

    # 10-11. Each resume guard bypasses local cleanup.
    test_exception_paths()
    test_duration_unwind()
    test_shared_release_unwind()

    # 12. A state above 3 is not modelled.
    env = Env(state=4)
    try:
        run(env, helper_true)
        raised = False
    except ValueError:
        raised = True
    check("state 4 raises", raised)

    # 13. Native byte width: the state byte at +0x90, the tag
    # byte at +0x88 and the flag byte at +0x18 are single bytes,
    # so only their low 8 bits are read. State 0x100 takes the
    # state-0 arm, state 0x103 the state-3 arm, a tag of 0x103
    # still gates the counted-field release, and a flag of
    # 0x100 reads as clear for the destructor choice. State
    # byte 4 (0x104) remains unmodelled.
    env = Env(value=0.0, state=0x100)
    outcome, events = run(env, helper_true)
    check("state 0x100 reads as state 0",
          outcome == ("returned", 0) and env.state == 1
          and env.copy == 0.0)
    env = Env(value=9.0, tag=7, state=0x103)
    outcome, events = run(env, helper_true)
    check("state 0x103 reads as state 3",
          outcome == ("returned", 1) and env.state == 3
          and env.copy is None)
    env = Env(value=2.5, arc_count=1, flag=0x100, tag=0x103,
              state=3)
    outcome, events = run(env, helper_false)
    check("tag 0x103 reads as tag 3 and releases",
          outcome == ("returned", 0) and env.arc_count == 0
          and any("release field +0x28" in e for e in events))
    check("flag 0x100 reads as clear for destructor",
          any("%#x" % ARC_DTOR_FLAG_CLEAR in e for e in events)
          and not any("%#x" % ARC_DTOR_FLAG_SET in e
                      for e in events))
    env = Env(state=0x104)
    try:
        run(env, helper_true)
        raised = False
    except ValueError:
        raised = True
    check("state 0x104 reads as unmodelled state 4", raised)

    # Arc counter is a qword: 2**64 + 1 reads as 1 and
    # decrements to zero, so the destructor runs.
    env = Env(value=2.5, arc_count=(1 << 64) + 1, flag=1, tag=3,
              state=3)
    outcome, events = run(env, helper_false)
    check("arc counter qword width",
          outcome == ("returned", 0)
          and env.arc_count == 0
          and any("destructor" in e for e in events))
    env = Env(value=2.5, arc_count=0, flag=1, tag=3, state=3)
    outcome, events = run(env, helper_false)
    check("arc counter decrement wraps",
          env.arc_count == (1 << 64) - 1)

    test_read_fields_must_be_exact_ints()
    test_env_and_events_must_be_exact()
    test_pinned_constants_refused_0045()

    print("async_value_transition_2f550_115: %d checks pass"
          % len(CHECKS))


if __name__ == "__main__":
    main()
