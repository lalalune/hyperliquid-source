"""Tests for the node #115 routine 0x5d520d0 model (RE-001 map-at lookup).

Run directly (pytest is not installed on this VM):
    python3 -c "import importlib.util; ..."
or through the packet's verify.py, which runs every test_* function here.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from map_at_lookup_520d0_115 import (  # noqa: E402
    SENTINEL, Node, OutOfRangeError, Temp, map_at_lookup)


class Harness:
    def __init__(self, temps):
        self.temps = temps  # tag -> Temp
        self.calls = []
        self.deletes = []
        self.assigns = []

    def builder(self, tag, field):
        self.calls.append((tag, field))
        return self.temps[tag]

    def assign(self, out, temp):
        self.assigns.append((out, temp))

    def delete(self, pointer):
        self.deletes.append(pointer)


def _full_graph():
    # Phase A chain (+0x10): h -> a -> b (tail kind 0).
    # Phase 1 walk from h: h (kind 0) steps via alt to x (kind 1).
    # Phase 2 walk from h: h (kind 0) -> x (kind 1) via alt -> y (kind 2).
    y = Node(kind=2, field=0x2002)
    x = Node(kind=1, alt=y, field=0x1001)
    b = Node(kind=0, field=0x000B)
    a = Node(kind=9, nxt=b, field=0x000A)
    h = Node(kind=0, nxt=a, alt=x, field=0x0000)
    return h


def test_full_path_tags_and_copy():
    h = _full_graph()
    hs = Harness({0: Temp(0, 0xAAAA, 0xBB, 0xC0),
                  1: Temp(0, 0xDDDD, 0xEE, 0xC1),
                  2: Temp(0, 0x12345678, 0x9ABC, 0xC2)})
    out, events = map_at_lookup(1, 1, h, hs.builder, hs.assign, hs.delete)
    assert hs.calls == [(0, 0x000B), (1, 0x1001), (2, 0x2002)], hs.calls
    assert hs.deletes == [0xC0, 0xC1], hs.deletes
    assert hs.assigns == [], hs.assigns
    assert (out.dword, out.word, out.qword) == (0x12345678, 0x9ABC, 0xC2)
    assert out.gap is None
    assert events == [("build", 0, 0x000B), ("delete", 0xC0),
                      ("build", 1, 0x1001), ("delete", 0xC1),
                      ("build", 2, 0x2002)], events


def test_temp_null_qword_spelling_skips_delete():
    # The temp qword is a pointer slot, so a plain integer null
    # spelling (0, or 2**64 wrapping to it) is skipped by the
    # delete check exactly like None, on both gated phases and
    # on the zero-record assign path.
    for null_qword in (0, 2 ** 64):
        hs = Harness({0: Temp(0, 0, 0, null_qword),
                      1: Temp(0, 0, 0, null_qword),
                      2: Temp(0, 7, 8, 0xC2)})
        out, events = map_at_lookup(1, 1, _full_graph(),
                                    hs.builder, hs.assign, hs.delete)
        assert hs.deletes == [], hs.deletes
        assert events == [("build", 0, 0x000B), ("build", 1, 0x1001),
                          ("build", 2, 0x2002)], events
        assert (out.dword, out.word, out.qword) == (7, 8, 0xC2)
        hs = Harness({0: Temp(1, 0, 0, null_qword)})
        out, events = map_at_lookup(1, 1, _full_graph(),
                                    hs.builder, hs.assign, hs.delete)
        assert hs.deletes == [], hs.deletes
        assert len(hs.assigns) == 1
        assert (out.dword, out.word, out.qword) == (0, 0, 0)


def test_phase_a_flag_zero_path():
    h = _full_graph()
    hs = Harness({0: Temp(1, 0, 0, 0xD0), 1: Temp(0), 2: Temp(0)})
    out, events = map_at_lookup(1, 1, h, hs.builder, hs.assign, hs.delete)
    assert hs.calls == [(0, 0x000B)], hs.calls
    assert len(hs.assigns) == 1
    assert (out.dword, out.word, out.qword) == (0, 0, 0)
    assert hs.deletes == [0xD0], hs.deletes
    assert events[0] == ("build", 0, 0x000B)
    assert ("assign",) in events


def test_phase_1_flag_zero_path():
    h = _full_graph()
    hs = Harness({0: Temp(0, 0, 0, 0xC0),
                  1: Temp(1, 0, 0, 0xD1), 2: Temp(0)})
    out, events = map_at_lookup(1, 1, h, hs.builder, hs.assign, hs.delete)
    assert hs.calls == [(0, 0x000B), (1, 0x1001)], hs.calls
    assert len(hs.assigns) == 1
    assert (out.dword, out.word, out.qword) == (0, 0, 0)
    assert hs.deletes == [0xC0, 0xD1], hs.deletes


def test_flag0_zero_skips_phase_a():
    h = _full_graph()
    hs = Harness({1: Temp(0, 0, 0, 0xC1),
                  2: Temp(0, 7, 8, 0xC2)})
    out, _ = map_at_lookup(0, 1, h, hs.builder, hs.assign, hs.delete)
    assert hs.calls == [(1, 0x1001), (2, 0x2002)], hs.calls
    assert (out.dword, out.word, out.qword) == (7, 8, 0xC2)


def test_both_flags_zero_goes_straight_to_phase_2():
    h = _full_graph()
    hs = Harness({2: Temp(0, 7, 8, 0xC2)})
    out, _ = map_at_lookup(0, 0, h, hs.builder, hs.assign, hs.delete)
    assert hs.calls == [(2, 0x2002)], hs.calls
    assert (out.dword, out.word, out.qword) == (7, 8, 0xC2)


def test_null_head_throws():
    hs = Harness({2: Temp(0)})
    try:
        map_at_lookup(0, 0, None, hs.builder, hs.assign, hs.delete)
    except OutOfRangeError as exc:
        assert str(exc) == "map::at"
    else:
        raise AssertionError("null head must throw")


def test_null_qword_head_and_links():
    # Head, next (+0x10) and alt (+0x18) are pointer slots, so a
    # plain integer null spelling (0, or 2**64 wrapping to it)
    # terminates the walks / throws map::at exactly like None,
    # like the temp qword already does.
    for null_qword in (0, 2 ** 64):
        hs = Harness({2: Temp(0)})
        try:
            map_at_lookup(1, 1, null_qword, hs.builder, hs.assign,
                          hs.delete)
        except OutOfRangeError as exc:
            assert str(exc) == "map::at"
        else:
            raise AssertionError("null qword head must throw")
        assert hs.calls == [], hs.calls
        # A candidate whose next link is a null qword ends the
        # phase-2 descent and is still the candidate built.
        hs = Harness({2: Temp(0, 7, 8, 0xC2)})
        cand = Node(kind=2, nxt=null_qword, field=0x2002)
        out, _ = map_at_lookup(0, 0, cand, hs.builder, hs.assign,
                               hs.delete)
        assert hs.calls == [(2, 0x2002)], hs.calls
        assert (out.dword, out.word, out.qword) == (7, 8, 0xC2)
        # An alt link spelled as a null qword ends the walk with
        # no candidate, so it throws instead of dereferencing 0.
        hs = Harness({2: Temp(0)})
        try:
            map_at_lookup(0, 0, Node(kind=0, alt=null_qword),
                          hs.builder, hs.assign, hs.delete)
        except OutOfRangeError as exc:
            assert str(exc) == "map::at"
        else:
            raise AssertionError("null qword alt must throw")
        assert hs.calls == [], hs.calls


def test_phase_a_chain_ending_at_sentinel_throws():
    h = Node(kind=0, nxt=SENTINEL)
    hs = Harness({0: Temp(0)})
    try:
        map_at_lookup(1, 0, h, hs.builder, hs.assign, hs.delete)
    except OutOfRangeError as exc:
        assert str(exc) == "map::at"
    else:
        raise AssertionError("sentinel tail must throw")
    assert hs.calls == [], hs.calls


def test_phase_a_tail_kind_nonzero_throws():
    h = Node(kind=0, nxt=Node(kind=3))
    hs = Harness({0: Temp(0)})
    try:
        map_at_lookup(1, 0, h, hs.builder, hs.assign, hs.delete)
    except OutOfRangeError as exc:
        assert str(exc) == "map::at"
    else:
        raise AssertionError("nonzero tail kind must throw")


def test_phase_1_candidate_kind_above_gate_throws():
    h = Node(kind=2)
    hs = Harness({1: Temp(0)})
    try:
        map_at_lookup(0, 1, h, hs.builder, hs.assign, hs.delete)
    except OutOfRangeError as exc:
        assert str(exc) == "map::at"
    else:
        raise AssertionError("kind-2 phase-1 candidate must throw")


def test_phase_1_no_candidate_throws():
    h = Node(kind=0, alt=Node(kind=0))
    hs = Harness({1: Temp(0)})
    try:
        map_at_lookup(0, 1, h, hs.builder, hs.assign, hs.delete)
    except OutOfRangeError as exc:
        assert str(exc) == "map::at"
    else:
        raise AssertionError("no candidate must throw")


def test_phase_2_candidate_kind_above_gate_throws():
    h = Node(kind=3)
    hs = Harness({2: Temp(0)})
    try:
        map_at_lookup(0, 0, h, hs.builder, hs.assign, hs.delete)
    except OutOfRangeError as exc:
        assert str(exc) == "map::at"
    else:
        raise AssertionError("kind-3 phase-2 candidate must throw")


def test_native_width_flags_kind_temp_flag_and_copy():
    # Holder flags are dwords (mov/test %r8d): 2**32 reads as 0, so
    # both gated phases are skipped and phase 2 runs directly. Node
    # kind is a byte at +0x20 (cmpb): 0x102 reads as kind 2. The
    # phase-2 copy is dword + word (mov %eax / movzwl + mov %ax), so
    # out-of-width temp fields are truncated.
    h = Node(kind=0x102, field=0x55)
    hs = Harness({2: Temp(0, 0x1_12345678, 0x1_9ABC, 0xC2)})
    out, _ = map_at_lookup(1 << 32, 1 << 32, h,
                           hs.builder, hs.assign, hs.delete)
    assert hs.calls == [(2, 0x55)], hs.calls
    assert (out.dword, out.word, out.qword) == (0x12345678, 0x9ABC, 0xC2)

    # A temp flag byte of 0x100 (cmpb $0,(%rsp)) reads as 0 and must
    # not take the zero-record path in phase A or phase 1; kinds
    # 0x100/0x101/0x102 read as kinds 0/1/2 through all three phases.
    y = Node(kind=0x102, field=0x2002)
    x = Node(kind=0x101, alt=y, field=0x1001)
    b = Node(kind=0x100, field=0x000B)
    h = Node(kind=0x100, nxt=b, alt=x, field=0x0000)
    hs = Harness({0: Temp(0x100, 0, 0, 0xC0),
                  1: Temp(0x100, 0, 0, 0xD1),
                  2: Temp(0, 7, 8, 0xC2)})
    out, _ = map_at_lookup(1, 1, h, hs.builder, hs.assign, hs.delete)
    assert hs.calls == [(0, 0x000B), (1, 0x1001), (2, 0x2002)], hs.calls
    assert hs.assigns == [], hs.assigns
    assert (out.dword, out.word, out.qword) == (7, 8, 0xC2)

    # Kind 0x103 reads as kind 3 and still throws in phase 2.
    hs = Harness({2: Temp(0)})
    try:
        map_at_lookup(0, 0, Node(kind=0x103),
                      hs.builder, hs.assign, hs.delete)
    except OutOfRangeError:
        pass
    else:
        raise AssertionError("kind byte 3 must throw")


def test_phase_2_copy_leaves_gap_unwritten():
    h = Node(kind=2, field=0x55)
    hs = Harness({2: Temp(0, 0x11111111, 0x2222, 0x33333333)})
    out, _ = map_at_lookup(0, 0, h, hs.builder, hs.assign, hs.delete)
    assert hs.calls == [(2, 0x55)], hs.calls
    assert hs.deletes == [], hs.deletes
    assert (out.dword, out.word, out.qword) == (0x11111111, 0x2222, 0x33333333)
    assert out.gap is None



def test_native_width_exactness():
    # Flag dwords, kind/temp-flag bytes and the copied dword/word:
    # bool must not alias 1.
    hs = Harness({2: Temp(0, 7, 8, 0xC2)})
    for fn in (lambda: map_at_lookup(True, 0, Node(kind=2),
                                     hs.builder, hs.assign, hs.delete),
               lambda: map_at_lookup(0, True, Node(kind=2),
                                     hs.builder, hs.assign, hs.delete),
               lambda: map_at_lookup(0, 0, Node(kind=True),
                                     hs.builder, hs.assign, hs.delete)):
        try:
            fn()
        except ValueError:
            pass
        else:
            raise AssertionError("bool native field not refused")
    # temp flag is read on the phase-A arm, not phase 2.
    hs = Harness({0: Temp(True)})
    try:
        map_at_lookup(1, 0, _full_graph(), hs.builder, hs.assign, hs.delete)
    except ValueError:
        pass
    else:
        raise AssertionError("bool temp flag not refused")
    for temp in (Temp(0, True, 8), Temp(0, 7, True),
                 Temp(0, 7, 8, True), Temp(0, 7, 8, 1.0)):
        hs = Harness({2: temp})
        try:
            map_at_lookup(0, 0, Node(kind=2),
                          hs.builder, hs.assign, hs.delete)
        except ValueError:
            pass
        else:
            raise AssertionError("bool temp field not refused")

    # A wide exact qword spelling wraps to its low 64 bits, and a
    # null qword stays null.
    hs = Harness({2: Temp(0, 7, 8, (1 << 64) + 0xC2)})
    out, _ = map_at_lookup(0, 0, Node(kind=2),
                           hs.builder, hs.assign, hs.delete)
    assert out.qword == 0xC2
    hs = Harness({2: Temp(0, 7, 8, None)})
    out, _ = map_at_lookup(0, 0, Node(kind=2),
                           hs.builder, hs.assign, hs.delete)
    assert out.qword is None


def test_exact_graph_temp_and_callees():
    # Graph nodes are the modelled Node records: a duck-typed
    # or subclass node spells kind/next/alt/field, and a
    # foreign link crashes the walks with a raw AttributeError.
    class Duck:
        kind = 2
        next = None
        alt = None
        field = 0x55

    class SpellingNode(Node):
        @property
        def kind(self):
            return 2

        @kind.setter
        def kind(self, value):
            pass

    hs = Harness({2: Temp(0, 7, 8, 0xC2)})
    for bad_head in (5, "node", Duck(), SpellingNode(kind=9, field=0x55)):
        try:
            map_at_lookup(0, 0, bad_head, hs.builder, hs.assign, hs.delete)
        except ValueError:
            pass
        else:
            raise AssertionError("foreign head not refused: %r" % (bad_head,))
    try:
        map_at_lookup(0, 0, Node(kind=0, alt="node"), hs.builder,
                      hs.assign, hs.delete)
    except ValueError:
        pass
    else:
        raise AssertionError("foreign alt link not refused")
    assert hs.calls == []

    # The candidate field is a qword captured once before the
    # builder runs: a bool field refuses with no build call, a
    # wide field builds at its low 64 bits, and a builder that
    # rewrites the node cannot respell the recorded build.
    try:
        map_at_lookup(0, 0, Node(kind=2, field=True), hs.builder,
                      hs.assign, hs.delete)
    except ValueError:
        pass
    else:
        raise AssertionError("bool field not refused")
    assert hs.calls == []
    hs = Harness({2: Temp(0, 7, 8, 0xC2)})
    out, events = map_at_lookup(0, 0, Node(kind=2, field=(1 << 64) + 0x55),
                                hs.builder, hs.assign, hs.delete)
    assert events == [("build", 2, 0x55)], events
    node = Node(kind=2, field=0x55)

    def mutating_builder(tag, field):
        node.field = 0x99
        return Temp(0, 7, 8, 0xC2)

    out, events = map_at_lookup(0, 0, node, mutating_builder,
                                hs.assign, hs.delete)
    assert events == [("build", 2, 0x55)], events

    # Builder results are the modelled Temp records and the
    # callees must be callable where they are consulted.
    try:
        map_at_lookup(0, 0, Node(kind=2), "builder", hs.assign, hs.delete)
    except ValueError:
        pass
    else:
        raise AssertionError("non-callable builder not refused")
    hs = Harness({2: {"flag": 0, "dword": 7, "word": 8, "qword": 0xC2}})
    try:
        map_at_lookup(0, 0, Node(kind=2), hs.builder, hs.assign, hs.delete)
    except ValueError:
        pass
    else:
        raise AssertionError("foreign temp not refused")

    class SpellingTemp(Temp):
        @property
        def flag(self):
            return 1

        @flag.setter
        def flag(self, value):
            pass

    hs = Harness({0: SpellingTemp(0, 0, 0, 0xD0)})
    try:
        map_at_lookup(1, 0, _full_graph(), hs.builder, hs.assign, hs.delete)
    except ValueError:
        pass
    else:
        raise AssertionError("spelling temp not refused")


def test_delete_pointer_exact_and_zero_path_validation():
    # The temp qword reaches delete[] as a pointer: a bool
    # spelling must not be deleted as pointer 1, and the
    # recorded delete is the pointer captured before the call.
    hs = Harness({0: Temp(0, 0, 0, True), 2: Temp(0, 7, 8, 0xC2)})
    try:
        map_at_lookup(1, 0, _full_graph(), hs.builder, hs.assign, hs.delete)
    except ValueError:
        pass
    else:
        raise AssertionError("bool delete pointer not refused")
    assert hs.deletes == []

    temp = Temp(0, 0, 0, 0xC0)
    hs = Harness({0: temp, 2: Temp(0, 7, 8, 0xC2)})

    def mutating_delete(pointer):
        temp.qword = 0xEE

    out, events = map_at_lookup(1, 0, _full_graph(), hs.builder,
                                hs.assign, mutating_delete)
    assert ("delete", 0xC0) in events, events

    # A refused assign/delete spelling on the zero path runs
    # neither callee, and unread arms stay unread: the phase-2
    # copy path never consults assign or delete.
    hs = Harness({0: Temp(1, 0, 0, 0xD0)})
    try:
        map_at_lookup(1, 0, _full_graph(), hs.builder, "assign", hs.delete)
    except ValueError:
        pass
    else:
        raise AssertionError("non-callable assign not refused")
    assert hs.assigns == [] and hs.deletes == []
    hs = Harness({0: Temp(1, 0, 0, 0xD0)})
    try:
        map_at_lookup(1, 0, _full_graph(), hs.builder, hs.assign, "delete")
    except ValueError:
        pass
    else:
        raise AssertionError("non-callable delete not refused")
    assert hs.assigns == [] and hs.deletes == []
    hs = Harness({2: Temp(0, 7, 8, 0xC2)})
    out, _ = map_at_lookup(0, 0, Node(kind=2), hs.builder, "assign", "delete")
    assert (out.dword, out.word, out.qword) == (7, 8, 0xC2)


def test_missing_record_slots_refuse():
    # A Node/Temp whose slot was deleted after construction
    # refuses with ValueError instead of crashing the walks
    # with a raw AttributeError.
    def refuses(fn):
        try:
            fn()
        except ValueError:
            return
        raise AssertionError("expected ValueError for missing slot")

    node = Node(kind=0)
    del node.kind
    refuses(lambda: map_at_lookup(
        0, 0, node, lambda tag, field: Temp(0),
        lambda out, temp: None, lambda ptr: None))
    node = Node(kind=2)
    del node.next
    refuses(lambda: map_at_lookup(
        0, 0, node, lambda tag, field: Temp(0),
        lambda out, temp: None, lambda ptr: None))
    temp = Temp(0)
    del temp.dword
    refuses(lambda: map_at_lookup(
        0, 0, Node(kind=2), lambda tag, field: temp,
        lambda out, t: None, lambda ptr: None))


def test_record_slots_require_exact_instance_keys():
    # Only an exact str key in the instance dict is the stored
    # slot: a str-subclass key hash-equal to kind/dword spelled
    # the kind byte and the phase-2 copy through getattr even
    # though no such field was stored on the record.
    class SpellingStr(str):
        pass

    node = Node(kind=9, field=0x55)
    del node.kind
    node.__dict__[SpellingStr("kind")] = 2
    hs = Harness({2: Temp(0, 7, 8, 0xC2)})
    try:
        map_at_lookup(0, 0, node, hs.builder, hs.assign, hs.delete)
    except ValueError:
        pass
    else:
        raise AssertionError("subclass-key kind slot not refused")
    assert hs.calls == []

    temp = Temp(0, 7, 8, 0xC2)
    del temp.dword
    temp.__dict__[SpellingStr("dword")] = 0x1234
    hs = Harness({2: temp})
    try:
        map_at_lookup(0, 0, Node(kind=2),
                      hs.builder, hs.assign, hs.delete)
    except ValueError:
        pass
    else:
        raise AssertionError("subclass-key dword slot not refused")
