"""Native qword checks for drain_append_527a0_115.

The routine reads qwords (base count at +0x148, inline/heap
element slots, guard target), so _qword must mask to 64 bits
and refuse non-exact ints: an int subclass's __and__ can return
anything, corrupting the stored element.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from drain_append_527a0_115 import Deque, Source, _qword, drain, map_growth_slots

CHECKS = [0]


def check(cond, label):
    assert cond, label
    CHECKS[0] += 1


def raises(fn, label):
    try:
        fn()
    except (ValueError, TypeError):
        CHECKS[0] += 1
    else:
        raise AssertionError(label)


def fresh_dq():
    return Deque([[None] * 64], (0, 0), (0, 0))


def main():
    # In-width / wide spellings read at native qword width.
    check(_qword("x", 5) == 5, "in-width")
    check(_qword("x", (1 << 64) + 5) == 5, "wide wraps")
    check(_qword("x", -1) == (1 << 64) - 1, "negative wraps")
    check(map_growth_slots(0) == 3, "map growth empty")
    check(map_growth_slots(1 << 64) == 3, "map size wide-zero")

    # Normal drain unchanged.
    dq = fresh_dq()
    src = Source([11, 22] + [0] * 6, [], 2)
    trace = drain(0x60D5390, dq, src)
    check(dq.slots[0][0] == 11 and dq.slots[0][1] == 22, "drained values")
    check(src.base == 0, "base zeroed")
    check(trace[0] == ("guard", 0x60D5390), "guard trace")

    # Wide element spelling stored masked.
    dq = fresh_dq()
    drain(0x60D5390, dq, Source([(1 << 64) + 7] + [0] * 7, [], 1))
    check(dq.slots[0][0] == 7, "wide element masked")

    # Non-exact ints refused, incl. a lying int subclass.
    class EvilInt(int):
        def __and__(self, other):
            return 999

    raises(lambda: _qword("x", EvilInt(5)), "int subclass refused")
    raises(lambda: _qword("x", True), "bool refused")
    raises(lambda: _qword("x", 5.0), "float refused")
    raises(lambda: map_growth_slots(EvilInt(0)), "subclass map size refused")
    dq = fresh_dq()
    raises(lambda: drain(0x60D5390, dq,
                         Source([EvilInt(5)] + [0] * 7, [], 1)),
           "subclass element refused")
    check(dq.slots[0][0] is None, "nothing stored on refusal")
    raises(lambda: drain(EvilInt(0x60D5390), fresh_dq(),
                         Source([0] * 8, [], 0)),
           "subclass guard target refused")
    raises(lambda: Source([0] * 8, [], EvilInt(1)).count(),
           "subclass base refused")

    # 0x5d52994/0x5d52998/0x5d52b13: 2 * (map_size + 1) wraps at 64 bits.
    check(map_growth_slots((1 << 63) - 1) == 0, "map growth wraps to 0")
    check(map_growth_slots((1 << 63) + 5) == 12, "map growth wraps below MAX_SIZE")
    try:
        map_growth_slots(0x8800000000000000)
    except Exception as exc:
        check(type(exc).__name__ == "BadAlloc", "wrapped >MAX_SIZE with >>61 == 0 raises BadAlloc")
    else:
        raise AssertionError("expected BadAlloc on wrapped 0x1000000000000002")

    print("%d checks pass" % CHECKS[0])


if __name__ == "__main__":
    main()
