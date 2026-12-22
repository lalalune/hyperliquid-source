"""Tests for the node #115 shared release model (0x5a52490).

Target-grounded expectations: the state-2 early return that
touches nothing; the first callee running before any release
step with its result discarded; the lock-dec on the +0x08
refcount with the destructor chosen by the +0x00 byte only when
the count reaches 0; the +0x30/+0x38 callback tail call through
[table + 0x18]; and the three LSDA landing pads (pair-release
redo for a first-callee raise, callback-only for a destructor
raise, the 'panic in a destructor during cleanup' shim for a
raise inside cleanup). Run from the repository root:

    python3 tests/test_shared_release_52490_115.py
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from shared_release_52490_115 import (
    CALLBACK_DATA_OFFSET, CALLBACK_ENTRY_OFFSET, CALLBACK_TABLE_OFFSET,
    DESTRUCTOR_NONZERO, DESTRUCTOR_ZERO, FIRST_CALLEE, PAIR_HELPER,
    PANIC_MESSAGE, PANIC_SHIM, REFCOUNT_POINTER_OFFSET, RELEASED_STATE,
    ROUTINE, ROUTINE_FDE, ROUTINE_SIZE, STATE_OFFSET, UNWIND_RESUME,
    Cell, CleanupPanic, release)

CHECKS = []


def check(name, condition):
    if not condition:
        raise AssertionError("failed: %s" % name)
    CHECKS.append(name)


def kinds(events):
    return [event[0] for event in events]


def main():
    # Pinned constants.
    check("routine address", ROUTINE == 0x5A52490)
    check("routine fde", ROUTINE_FDE == (0x5A52490, 0x5A52518))
    check("routine size", ROUTINE_SIZE == 136)
    check("state offset", STATE_OFFSET == 0x00)
    check("refcount offset", REFCOUNT_POINTER_OFFSET == 0x08)
    check("callback table offset", CALLBACK_TABLE_OFFSET == 0x30)
    check("callback data offset", CALLBACK_DATA_OFFSET == 0x38)
    check("callback entry offset", CALLBACK_ENTRY_OFFSET == 0x18)
    check("released state", RELEASED_STATE == 2)
    check("panic message",
          PANIC_MESSAGE == "panic in a destructor during cleanup"
          and len(PANIC_MESSAGE) == 0x24)

    # State 2: immediate return, nothing else is touched even
    # with a live refcount and a present callback table.
    cell = Cell(state=2, refcount=7, callback_table=0x1000,
                callback_data=0x55)
    events = []
    check("state 2 returns noop", release(cell, events) == "noop")
    check("state 2 emits only the noop event", kinds(events) == ["noop"])
    check("state 2 leaves the refcount", cell.refcount == 7)

    # The first callee runs first, before the decrement.
    cell = Cell(state=1, refcount=3)
    events = []
    check("plain release returns", release(cell, events) == "returned")
    check("first callee is the first event",
          events[0] == ("first-callee", FIRST_CALLEE, "cell"))
    check("decrement follows", events[1] == ("dec", 2))
    check("no destructor above zero",
          "destructor" not in kinds(events))
    check("no callback without a table",
          "callback-tail" not in kinds(events))

    # Decrement to exactly 0 calls the destructor chosen by the
    # selector byte, with the +0x08 field as its argument.
    cell = Cell(state=0, refcount=1)
    events = []
    release(cell, events)
    check("zero selector picks the zero destructor",
          ("destructor", DESTRUCTOR_ZERO, "cell+0x8") in events)
    cell = Cell(state=1, refcount=1)
    events = []
    release(cell, events)
    check("nonzero selector picks the nonzero destructor",
          ("destructor", DESTRUCTOR_NONZERO, "cell+0x8") in events)
    cell = Cell(state=3, refcount=1)
    events = []
    release(cell, events)
    check("selector 3 picks the nonzero destructor",
          ("destructor", DESTRUCTOR_NONZERO, "cell+0x8") in events)
    cell = Cell(state=0x100, refcount=1)
    events = []
    release(cell, events)
    check("selector is the low byte of the state dword",
          ("destructor", DESTRUCTOR_ZERO, "cell+0x8") in events)

    # Callback: tail-called through [table + 0x18] with the
    # +0x38 data value in rdi, after the pair release.
    cell = Cell(state=1, refcount=2, callback_table=0x9000,
                callback_data=0x1234)
    events = []
    check("callback release tail-calls",
          release(cell, events) == "tail-called")
    check("callback is the last event",
          events[-1] == ("callback-tail", 0x9000 + 0x18, 0x1234))
    check("pair release precedes the callback",
          kinds(events) == ["first-callee", "dec", "callback-tail"])

    # First callee raises: pad 0x5a524ef redoes the pair release
    # through the standalone helper, calls the callback, resumes.
    cell = Cell(state=1, refcount=1, callback_table=0x9000,
                callback_data=0x77)
    events = []
    try:
        release(cell, events, fail="first")
        check("first-callee raise propagates", False)
    except RuntimeError:
        pass
    check("cleanup runs the pair helper",
          ("pair-helper", PAIR_HELPER) in events)
    check("cleanup decrements exactly once",
          kinds(events).count("dec") == 1)
    check("cleanup calls the destructor on zero",
          ("destructor", DESTRUCTOR_NONZERO, "cell+0x8") in events)
    check("cleanup calls (not tail-calls) the callback",
          ("callback-call", 0x9000 + 0x18, 0x77) in events
          and "callback-tail" not in kinds(events))
    check("cleanup ends in resume",
          events[-1] == ("resume", UNWIND_RESUME))

    # Destructor raises: pad 0x5a524ea runs only the callback
    # step; the pair release is not redone.
    cell = Cell(state=0, refcount=1, callback_table=0x9000,
                callback_data=0x99)
    events = []
    try:
        release(cell, events, fail="destructor")
        check("destructor raise propagates", False)
    except RuntimeError:
        pass
    check("destructor pad skips the pair helper",
          "pair-helper" not in kinds(events))
    check("destructor pad decrements exactly once",
          kinds(events).count("dec") == 1)
    check("destructor pad calls the callback",
          ("callback-call", 0x9000 + 0x18, 0x99) in events)
    check("destructor pad ends in resume",
          events[-1] == ("resume", UNWIND_RESUME))

    # A raise inside cleanup (here the redone destructor, and
    # separately the cleanup callback) goes to the shim at
    # 0x5a52512 instead of resuming.
    cell = Cell(state=1, refcount=1)
    events = []
    try:
        release(cell, events, fail={"first", "destructor"})
        check("cleanup destructor raise panics", False)
    except CleanupPanic:
        pass
    check("cleanup panic names the shim",
          ("cleanup-panic", PANIC_SHIM, PANIC_MESSAGE) in events)
    check("cleanup panic never resumes",
          "resume" not in kinds(events))
    cell = Cell(state=1, refcount=1, callback_table=0x9000)
    events = []
    try:
        release(cell, events, fail={"destructor", "callback"})
        check("cleanup callback raise panics", False)
    except CleanupPanic:
        pass
    check("cleanup callback panic names the shim",
          ("cleanup-panic", PANIC_SHIM, PANIC_MESSAGE) in events)

    # Corruption control: a null +0x08 pointer on a live cell is
    # refused by the model (the binary faults on the lock dec).
    cell = Cell(state=1, refcount=None)
    events = []
    try:
        release(cell, events)
        check("null refcount pointer refused", False)
    except ValueError:
        pass
    check("null refcount still ran the first callee first",
          kinds(events) == ["first-callee"])

    # Native widths: the state compare is cmpl (dword), the
    # refcount decrement lock decq and the callback table test
    # %rax (qwords), so values past those widths wrap.
    cell = Cell(state=2 + (1 << 32), refcount=7,
                callback_table=0x1000)
    events = []
    check("state dword wraps to the released state",
          release(cell, events) == "noop" and cell.refcount == 7)
    cell = Cell(state=1, refcount=1 + (1 << 64))
    events = []
    release(cell, events)
    check("refcount qword wraps to zero and destructs",
          cell.refcount == 0
          and ("destructor", DESTRUCTOR_NONZERO, "cell+0x8") in events)
    cell = Cell(state=1, refcount=0)
    events = []
    release(cell, events)
    check("refcount zero wraps to 2^64-1 without a destructor",
          cell.refcount == (1 << 64) - 1
          and "destructor" not in kinds(events))
    cell = Cell(state=1, refcount=2, callback_table=1 << 64,
                callback_data=0x55)
    events = []
    check("callback table qword wraps to absent",
          release(cell, events) == "returned")
    cell = Cell(state=1, refcount=2,
                callback_table=(1 << 64) - 0x10,
                callback_data=(1 << 64) + 0x55)
    events = []
    release(cell, events)
    check("callback entry and data are qword-width",
          events[-1] == ("callback-tail", 0x8, 0x55))

    test_native_width_exactness_2300()
    test_exact_fail_shapes_0745()
    test_respelled_cell_field_keys_refuse_and_unread_arms_stay_unread()
    print("%d checks pass" % len(CHECKS))


def test_native_width_exactness_2300():
    # State is a dword, refcount/callback fields qwords: bool/float
    # spellings refuse before any event or decrement.
    for bad in (True, 1.0, "1", None):
        for cell in (Cell(state=bad, refcount=2),
                     # refcount None is the null-pointer spelling,
                     # refused after the first callee by contract.
                     Cell(state=1, refcount=bad if bad is not None else 1.0),
                     Cell(state=1, refcount=2, callback_table=bad),
                     Cell(state=1, refcount=2, callback_table=0x1000,
                          callback_data=bad)):
            events = []
            try:
                release(cell, events)
            except ValueError:
                pass
            else:
                raise AssertionError(f"accepted {bad!r}")
            check("refused release emits nothing", events == [])
    # The released arm touches nothing else, and callback_data is
    # unread when the table is absent.
    cell = Cell(state=2, refcount="unread", callback_table="unread",
                callback_data="unread")
    check("released arm unread fields", release(cell, []) == "noop")
    cell = Cell(state=1, refcount=2, callback_table=0,
                callback_data="unread")
    check("absent callback data unread",
          release(cell, []) == "returned" and cell.refcount == 1)


def test_exact_fail_shapes_0745():
    # Unknown, list/dict-aliased or non-string fail spellings
    # refuse before any event instead of spelling a release
    # where the named step never raised; duck-typed cell and
    # events shapes refuse too. Genuine name/set forms keep
    # their pinned behaviour above.
    for make in (lambda: release(Cell(state=1, refcount=2), [],
                                 fail="frist"),
                 lambda: release(Cell(state=1, refcount=2), [],
                                 fail=["first"]),
                 lambda: release(Cell(state=1, refcount=2), [],
                                 fail={"first": 1}),
                 lambda: release(Cell(state=1, refcount=2), [],
                                 fail={1}),
                 lambda: release(Cell(state=1, refcount=2), [],
                                 fail=True),
                 lambda: release(object(), []),
                 lambda: release(Cell(state=1, refcount=2), {})):
        events = []
        try:
            make()
        except ValueError:
            continue
        raise AssertionError("malformed release spelling accepted")
    check("exact fail refusal emits nothing", events == [])

    # A modelled field deleted after construction refuses with
    # ValueError before any event, not a raw AttributeError; the
    # arms that never read a field stay unread.
    for field in ("state", "refcount", "callback_table",
                  "callback_data"):
        cell = Cell(state=0, refcount=2, callback_table=0x1000,
                    callback_data=7)
        delattr(cell, field)
        events = []
        try:
            release(cell, events)
        except ValueError:
            pass
        else:
            raise AssertionError("deleted %s accepted" % field)
        check("deleted %s emits nothing" % field, events == [])
    cell = Cell(state=2, refcount=2)
    del cell.refcount
    check("noop arm leaves refcount unread",
          release(cell, []) == "noop")
    cell = Cell(state=0, refcount=2, callback_table=0)
    del cell.callback_data
    check("absent table leaves callback_data unread",
          release(cell, []) == "returned")


def test_respelled_cell_field_keys_refuse_and_unread_arms_stay_unread():
    class Resp(str):
        pass

    def respell(cell, name):
        cell.__dict__[Resp(name)] = cell.__dict__.pop(name)
        return cell

    for field in ("state", "refcount", "callback_table",
                  "callback_data"):
        cell = respell(Cell(state=0, refcount=2,
                            callback_table=0x1000, callback_data=7),
                       field)
        events = []
        try:
            release(cell, events)
        except ValueError:
            pass
        else:
            raise AssertionError("respelled %s accepted" % field)
        check("respelled %s emits nothing" % field, events == [])
    # The released arm touches nothing else: a respelled refcount
    # stays unread there, and an absent table leaves a respelled
    # callback_data unread.
    cell = respell(Cell(state=2, refcount=2), "refcount")
    check("noop arm leaves respelled refcount unread",
          release(cell, []) == "noop")
    cell = respell(Cell(state=0, refcount=2, callback_table=0),
                   "callback_data")
    check("absent table leaves respelled callback_data unread",
          release(cell, []) == "returned")


if __name__ == "__main__":
    main()

