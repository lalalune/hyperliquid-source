"""Tests for the node #115 object release model
(tools/object_release_51c70_115.py, RE-001 work item
RE-001-object-release-51c70-115). Each check counts; the run prints
"<n> checks pass" on success.

Expectations are target-grounded: the +0x20 member released first,
the vector elements in order with null slots skipped, the buffer
delete with the capacity-minus-begin byte size only when begin is
non-null, and the +0x00 head released last via a tail jump -- all
read from the whole-function excerpt in the packet.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from object_release_51c70_115 import ReleaseObject, release_object

CHECKS = [0]


def check(condition, label):
    assert condition, label
    CHECKS[0] += 1


def expect_raises(fn, label):
    try:
        fn()
    except (ValueError, TypeError):
        CHECKS[0] += 1
    else:
        raise AssertionError(label)


def main():
    # Empty object: nothing happens, no buffer delete, no head release.
    check(release_object(ReleaseObject("empty")) == [],
          "empty object releases nothing")

    # Single member alone, before anything else.
    check(release_object(ReleaseObject("s", single="solo")) ==
          [("release", 0x20, "solo")],
          "single member released alone")

    # Head alone: the tail-jump release is the only event.
    check(release_object(ReleaseObject("h", head="top")) ==
          [("release_tail", 0x00, "top")],
          "head alone released via tail jump")

    # Vector alone: elements in order, null slot skipped, then the
    # buffer delete with capacity (4 slots) * 8 = 32 bytes.
    check(release_object(ReleaseObject(
        "v", elements=["a", None, "b"], buffer="buf",
        capacity_slots=4)) ==
        [("release", 0x08, "a"), ("release", 0x08, "b"),
         ("delete_buffer", "buf", 32)],
        "vector order, null skipped, buffer delete 32 bytes")

    # Buffer with capacity but no elements: the delete still runs
    # (begin non-null), with size capacity * 8.
    check(release_object(ReleaseObject(
        "e", buffer="buf", capacity_slots=2)) ==
        [("delete_buffer", "buf", 16)],
        "empty vector still deletes its buffer, 16 bytes")

    # Buffer with zero capacity and no elements: delete with size 0.
    check(release_object(ReleaseObject(
        "z", buffer="buf", capacity_slots=0)) ==
        [("delete_buffer", "buf", 0)],
        "zero-capacity buffer deletes with size 0")

    # Full order: single, vector elements, buffer delete, head tail.
    check(release_object(ReleaseObject(
        "full", head="top", single="solo",
        elements=["a", None, "b"], buffer="buf",
        capacity_slots=3)) ==
        [("release", 0x20, "solo"), ("release", 0x08, "a"),
         ("release", 0x08, "b"), ("delete_buffer", "buf", 24),
         ("release_tail", 0x00, "top")],
        "full order: single, vector, buffer, head tail")

    # All-null vector slots: no releases, but the buffer delete runs.
    check(release_object(ReleaseObject(
        "n", elements=[None, None], buffer="buf",
        capacity_slots=2)) ==
        [("delete_buffer", "buf", 16)],
        "all-null slots: no releases, buffer still deleted")

    # The routine writes no object slot: the object is unchanged.
    obj = ReleaseObject("u", head="top", single="solo",
                        elements=["a", "b"], buffer="buf",
                        capacity_slots=2)
    release_object(obj)
    check(obj.head == "top" and obj.single == "solo" and
          obj.elements == ["a", "b"] and obj.buffer == "buf" and
          obj.capacity_slots == 2, "object slots unchanged by release")

    # Repeated release gives the same event list (model is pure).
    twice = ReleaseObject("t", head="top", single="solo",
                          elements=["a"], buffer="buf", capacity_slots=1)
    check(release_object(twice) == release_object(twice),
          "release is repeatable in the model")

    # Input guards (model safety, not binary claims).
    expect_raises(lambda: release_object(None), "null object raises")
    expect_raises(lambda: ReleaseObject("g", head=123),
                  "non-string head token raises")
    expect_raises(lambda: ReleaseObject("g", single=123),
                  "non-string single token raises")
    expect_raises(lambda: ReleaseObject("g", elements=["a", 5]),
                  "non-string element token raises")
    expect_raises(lambda: ReleaseObject("g", elements=["a", "b"],
                                        buffer="buf", capacity_slots=1),
                  "length above capacity raises")
    expect_raises(lambda: ReleaseObject("g", elements=["a"]),
                  "elements without a buffer raise")
    expect_raises(lambda: ReleaseObject("g", capacity_slots=1),
                  "capacity without a buffer raises")
    expect_raises(lambda: ReleaseObject("g", capacity_slots=True),
                  "bool capacity raises")
    # capacity_slots is a qword: wide/negative values wrap on read.
    wide = ReleaseObject("w", buffer="buf", capacity_slots=(1 << 64) + 2)
    check(wide.capacity_slots == 2, "wide capacity reads at qword width")
    check(release_object(wide) == [("delete_buffer", "buf", 16)],
          "wide capacity delete size")
    neg = ReleaseObject("n", buffer="buf", capacity_slots=-1)
    check(release_object(neg) ==
          [("delete_buffer", "buf", 0xFFFFFFFFFFFFFFF8)],
          "negative capacity wraps at qword width")

    # A string/dict/generator is not a vector of slots: a string
    # would release its characters, a dict its keys, and a
    # generator was consumed by validation and dropped silently.
    expect_raises(lambda: ReleaseObject(
        "g", elements="ab", buffer="buf", capacity_slots=2),
        "string elements raise")
    expect_raises(lambda: ReleaseObject(
        "g", elements={"a": 1, "b": 2}, buffer="buf", capacity_slots=2),
        "dict elements raise")
    expect_raises(lambda: ReleaseObject(
        "g", elements=(x for x in ["a", "b"]), buffer="buf",
        capacity_slots=2), "generator elements raise")
    mutated = ReleaseObject("m", elements=["a"], buffer="buf",
                            capacity_slots=2)
    mutated.elements = "ab"
    expect_raises(lambda: release_object(mutated),
                  "string elements assigned after construction raise")
    check(release_object(ReleaseObject(
        "t", elements=("a", None), buffer="buf", capacity_slots=2)) ==
        [("release", 0x08, "a"), ("delete_buffer", "buf", 16)],
        "tuple elements still release in order")

    # Exact record, exact string name/tokens, and every slot
    # invariant re-checked at release time.
    class LyingToken(str):
        def __eq__(self, other):
            return True

    class LyingObject(ReleaseObject):
        @property
        def head(self):
            return "invented"

    expect_raises(lambda: ReleaseObject(LyingToken("g")),
                  "lying name token raises")
    expect_raises(lambda: ReleaseObject("g", head=LyingToken("h")),
                  "lying head token raises")
    expect_raises(lambda: ReleaseObject(
        "g", elements=[LyingToken("a")], buffer="buf",
        capacity_slots=1), "lying element token raises")
    expect_raises(lambda: ReleaseObject(
        "g", buffer=LyingToken("buf"), capacity_slots=1),
        "lying buffer token raises")
    lying = LyingObject.__new__(LyingObject)
    lying.name, lying.single = "g", None
    lying.elements, lying.buffer, lying.capacity_slots = [], None, 0
    expect_raises(lambda: release_object(lying),
                  "ReleaseObject subclass raises")
    for mutate, label in (
            (lambda o: setattr(o, "buffer", 123),
             "non-string buffer assigned after construction raises"),
            (lambda o: setattr(o, "head", LyingToken("h")),
             "lying head assigned after construction raises"),
            (lambda o: setattr(o, "elements", ["a", "b", "c"]),
             "length past capacity after construction raises"),
            (lambda o: setattr(o, "buffer", None),
             "null buffer with elements after construction raises")):
        mutated = ReleaseObject("m", head="top", elements=["a"],
                                buffer="buf", capacity_slots=2)
        mutate(mutated)
        expect_raises(lambda: release_object(mutated), label)
    check(release_object(ReleaseObject(
        "ok", head="top", elements=["a"], buffer="buf",
        capacity_slots=2)) ==
        [("release", 0x08, "a"), ("delete_buffer", "buf", 16),
         ("release_tail", 0x00, "top")],
        "exact object still releases in order")

    # A modelled field deleted after construction refuses with
    # TypeError instead of crashing raw with AttributeError, and
    # a str-subclass key hash-equal to the field name does not
    # spell a stored token back into existence.
    class FieldKey(str):
        pass

    for field in ("name", "head", "single", "elements", "buffer",
                  "capacity_slots"):
        mutated = ReleaseObject("d", head="top", elements=["a"],
                                buffer="buf", capacity_slots=2)
        delattr(mutated, field)
        expect_raises(lambda: release_object(mutated),
                      "deleted %s field raises" % field)
        mutated.__dict__[FieldKey(field)] = "invented"
        expect_raises(lambda: release_object(mutated),
                      "str-subclass %s key raises" % field)

    print("%d checks pass" % CHECKS[0])




import unittest as _unittest_2115
def _pinned_constants_refused_2115():
    # SINGLE_OFFSET rebound to 0x28 moved the single release to an
    # unread offset; VIRTUAL_RELEASE_SLOT deleted was never read.
    import object_release_51c70_115 as mod
    names = ('HEAD_OFFSET', 'VECTOR_BEGIN_OFFSET', 'VECTOR_END_OFFSET',
             'VECTOR_CAPACITY_OFFSET', 'SINGLE_OFFSET',
             'VIRTUAL_RELEASE_SLOT', 'ELEMENT_SIZE', 'MASK64',)
    saved = {name: getattr(mod, name) for name in names}
    def refused():
        try:
            mod.release_object(mod.ReleaseObject(
                'x', head='top', single='solo',
                elements=['a', None, 'b'],
                buffer='buf', capacity_slots=4))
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
        mod.SINGLE_OFFSET = 0x28
        try:
            refused()
        finally:
            mod.SINGLE_OFFSET = saved['SINGLE_OFFSET']
        del mod.VIRTUAL_RELEASE_SLOT
        try:
            refused()
        finally:
            mod.VIRTUAL_RELEASE_SLOT = saved['VIRTUAL_RELEASE_SLOT']
    finally:
        for name, value in saved.items():
            setattr(mod, name, value)
    assert mod.release_object(mod.ReleaseObject(
        'x', head='top', single='solo',
        elements=['a', None, 'b'], buffer='buf',
        capacity_slots=4)) == [
        ('release', 0x20, 'solo'),
        ('release', 0x08, 'a'), ('release', 0x08, 'b'),
        ('delete_buffer', 'buf', 32),
        ('release_tail', 0x00, 'top')]
    assert mod.release_object(
        mod.ReleaseObject('empty')) == []



class PinnedConstantsRefused2115(_unittest_2115.TestCase):
    def test_pinned_constants_refused_2115(self):
        _pinned_constants_refused_2115()

if __name__ == "__main__":
    main()
