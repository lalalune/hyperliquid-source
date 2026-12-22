"""Tests for tools/node_link_54630_115.py (node #115, 0x5d54630).

pytest is not installed on this VM; the packet verify.py invokes every
test_* function here directly, so each test is self-contained.
Chain slots are (slot_id, handler) pairs; the walk compares slot_id
values against the global value "G", exactly like the binary compares
each node's +0xc0 slot against the stored qword / previous slot.
"""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))

from node_link_54630_115 import Holder, Node, VPTR, link_node


def _handler(tag, freed_ptr="old"):
    calls = []

    def fn(out_pair, node, aux):
        calls.append(tag)
        out_pair[0] = "produced"
        out_pair[1] = freed_ptr
        aux[0] = "aux-value"

    fn.calls = calls
    return fn


def _chain(pairs):
    head = None
    for slot_id, fn in reversed(pairs):
        head = Node(slot_id=slot_id, slot_fn=fn, next_node=head)
    return head


def _std_chain():
    """Five nodes with distinct slot ids A..E (first diverges at once)."""
    return _chain([(t, _handler(t)) for t in "ABCDE"])


def _holder(chain, flag_c98=True, slot480_same=True, flag_17b2_zero=False):
    tail = Node()
    holder = Holder(
        chain_head=chain,
        global_slot="G",
        c98_nonzero=flag_c98,
        slot480_value="S" if slot480_same else "OTHER",
        slot480_global="S",
        slot480_fn=lambda h: "slot480-result",
        flag_17b2_zero=flag_17b2_zero,
        obj68_108="via-108",
        obj68_120="via-120",
        anchor_addr=0x11E0,
        anchor_tail=tail,
    )
    return holder, tail


def _handlers_of(chain):
    out = []
    node = chain
    while node is not None:
        out.append(node.slot_fn)
        node = node.next
    return out


def test_divergent_first_node_calls_its_slot():
    chain = _std_chain()
    ha = chain.slot_fn
    holder, tail = _holder(chain)
    node = link_node(holder, 0x41, 1)
    assert node is not None
    assert ha.calls == ["A"]
    assert holder.freed == ["old"]
    assert node.vptr == VPTR
    assert node.f10 == 1
    assert node.f30 == "aux-value"
    assert node.f38 == -1
    assert node.f40 == 0x41
    assert node.f08 == "via-108"
    assert holder.count == 1
    assert holder.mutex_calls == [("acquire_606ca40", 0x700),
                                  ("release_60d52f0", 0x700)]


def test_full_match_calls_fifth_node_unconditionally():
    chain = _chain([("G", _handler(t)) for t in "ABCDE"])
    hs = _handlers_of(chain)
    holder, tail = _holder(chain)
    node = link_node(holder, 0x07, 1)
    assert node is not None
    assert [h.calls for h in hs] == [[], [], [], [], ["E"]]
    assert node.f08 == "via-108"


def test_divergent_third_node_calls_only_its_slot():
    chain = _chain([("G", _handler("A")), ("G", _handler("B")),
                    ("X", _handler("C")), ("Y", _handler("D")),
                    ("Z", _handler("E"))])
    hs = _handlers_of(chain)
    holder, tail = _holder(chain)
    node = link_node(holder, 0x00, 0)
    assert node is not None
    assert hs[2].calls == ["C"]
    assert hs[0].calls == [] and hs[1].calls == []
    assert hs[3].calls == [] and hs[4].calls == []
    assert holder.mutex_calls == [("entry_60d5390", 0x700)]
    assert node.f08 == "via-108"


def test_c98_zero_flag_set_releases_then_destroys():
    holder, tail = _holder(_std_chain(), flag_c98=False)
    node = link_node(holder, 0x00, 1)
    assert node is None
    assert holder.count == 0
    assert holder.mutex_calls == [("acquire_606ca40", 0x700),
                                  ("release_60d52f0", 0x700)]
    assert len(holder.destroyed) == 1


def test_c98_zero_flag_clear_destroys_without_release():
    holder, tail = _holder(_std_chain(), flag_c98=False)
    node = link_node(holder, 0x00, 0)
    assert node is None
    assert holder.count == 0
    assert holder.mutex_calls == [("entry_60d5390", 0x700)]
    assert len(holder.destroyed) == 1


def test_slot480_divergent_overrides_field_08():
    holder, tail = _holder(_std_chain(), slot480_same=False)
    node = link_node(holder, 0x00, 1)
    assert node.f08 == "slot480-result"


def test_field_08_selects_120_when_17b2_zero():
    holder, tail = _holder(_std_chain(), flag_17b2_zero=True)
    node = link_node(holder, 0x00, 1)
    assert node.f08 == "via-120"


def test_splice_writes_and_count():
    holder, tail = _holder(_std_chain())
    node = link_node(holder, 0x00, 1)
    assert node.f18 == 0x11E0
    assert node.f20 is tail
    assert node.f28 == 0x11E0
    assert tail.f20 is node
    assert tail.f18 is node
    assert holder.count == 1


def test_null_out_pair_second_element_frees_nothing():
    def fn(out_pair, node, aux):
        out_pair[0] = "produced"
        out_pair[1] = None
        aux[0] = "aux-value"

    chain = _chain([("A", fn), ("B", _handler("B")),
                    ("C", _handler("C")), ("D", _handler("D")),
                    ("E", _handler("E"))])
    holder, tail = _holder(chain)
    node = link_node(holder, 0x00, 1)
    assert node is not None
    assert holder.freed == []


def test_flag_read_as_byte_and_count_wraps_qword():
    # edx is copied to r12d at 0x5d5463d and only r12b is tested
    # (test %r12b,%r12b at 0x5d54718 and 0x5d547b4), so flag=0x100
    # takes the flag-clear arm: entry helper, no release -- on both
    # the success and the c98-zero destroy paths. flag=0x101 is
    # nonzero at byte width and takes acquire + release.
    holder, tail = _holder(_std_chain())
    node = link_node(holder, 0x00, 0x100)
    assert node is not None
    assert holder.mutex_calls == [("entry_60d5390", 0x700)]

    holder, tail = _holder(_std_chain(), flag_c98=False)
    node = link_node(holder, 0x00, 0x100)
    assert node is None
    assert holder.mutex_calls == [("entry_60d5390", 0x700)]
    assert len(holder.destroyed) == 1

    holder, tail = _holder(_std_chain())
    node = link_node(holder, 0x00, 0x101)
    assert node is not None
    assert holder.mutex_calls == [("acquire_606ca40", 0x700),
                                  ("release_60d52f0", 0x700)]

    # addq $0x1,0x1228(%rbp) at 0x5d547ac wraps the qword count.
    holder, tail = _holder(_std_chain())
    holder.count = (1 << 64) - 1
    node = link_node(holder, 0x00, 1)
    assert node is not None
    assert holder.count == 0


def test_slot_values_read_at_qword_width():
    # Slot ids are qwords: a wrapped global slot matches node 0,
    # so the walk advances to the first differing node.
    chain = _chain([((1 << 64) + 7, _handler("A")),
                    (7, _handler("B")), (9, _handler("C")),
                    (10, _handler("D")), (11, _handler("E"))])
    holder, _tail = _holder(chain)
    holder.global_slot = 7
    holder.anchor_addr = (1 << 64) + 0x11E0
    node = link_node(holder, 0x41, 1)
    assert [h.calls for h in _handlers_of(chain)] == \
        [[], [], ["C"], [], []]
    assert node.f18 == 0x11E0 and node.f28 == 0x11E0
    # Wrapped slot480 value still equals its global.
    holder2, _tail2 = _holder(_std_chain())
    holder2.slot480_value = (1 << 64) + 5
    holder2.slot480_global = 5
    node2 = link_node(holder2, 0x41, 1)
    assert node2.f08 == "via-108"


def test_flag_byte_read_after_handler_call():
    chain = _std_chain()
    holder, _tail = _holder(chain)
    try:
        link_node(holder, 0x00, "bogus")
    except ValueError:
        pass
    else:
        raise AssertionError("malformed flag byte accepted")
    assert [h.calls for h in _handlers_of(chain)] == \
        [["A"], [], [], [], []]
    assert holder.freed == ["old"]
    assert holder.mutex_calls == []


def test_bool_flag_and_byte_raise():
    holder, _tail = _holder(_std_chain())
    try:
        link_node(holder, 0x00, True)
    except ValueError:
        pass
    else:
        raise AssertionError("bool flag byte accepted")
    holder, _tail = _holder(_std_chain())
    try:
        link_node(holder, True, 1)
    except ValueError:
        pass
    else:
        raise AssertionError("bool byte argument accepted")
    assert holder.mutex_calls == [("acquire_606ca40", 0x700)]


def test_byte_argument_unread_on_destroy_arm():
    holder, _tail = _holder(_std_chain(), flag_c98=False)
    node = link_node(holder, "bogus", 0)
    assert node is None
    assert len(holder.destroyed) == 1


def test_bool_count_anchor_and_slot_raise():
    holder, _tail = _holder(_std_chain())
    holder.count = True
    try:
        link_node(holder, 0x00, 1)
    except ValueError:
        pass
    else:
        raise AssertionError("bool holder count accepted")
    holder, _tail = _holder(_std_chain())
    holder.anchor_addr = True
    try:
        link_node(holder, 0x00, 1)
    except ValueError:
        pass
    else:
        raise AssertionError("bool anchor address accepted")
    chain = _chain([(True, _handler("A")), (7, _handler("B")),
                    (9, _handler("C")), (10, _handler("D")),
                    (11, _handler("E"))])
    holder, _tail = _holder(chain)
    holder.global_slot = 1
    try:
        link_node(holder, 0x00, 1)
    except ValueError:
        pass
    else:
        raise AssertionError("bool slot value accepted")


def test_null_qword_out_pair_second_element_not_freed():
    # The out pair's second element is a pointer qword freed with
    # delete[] only when non-null: a plain 0 (or 2**64 wrapping to
    # it) is the null that frees nothing, exactly like None, while
    # an opaque token still frees.
    for null_qword in (0, 2 ** 64, None):
        chain = _chain([("A", _handler("A", freed_ptr=null_qword))]
                       + [(t, _handler(t)) for t in "BCDE"])
        holder, tail = _holder(chain)
        node = link_node(holder, 0x41, 1)
        assert node is not None
        assert holder.freed == [], null_qword


def test_int_subclass_slot_and_anchor_raise():
    # Slot/anchor qwords are exact integers: an int subclass is
    # refused like bool, even one whose __and__ lies about its
    # value, while plain ints still wrap at qword width.
    class NamedInt(int):
        pass

    class LyingInt(int):
        def __and__(self, other):
            return 999

    for bad in (NamedInt(7), LyingInt(7)):
        chain = _chain([(bad, _handler("A")), (7, _handler("B")),
                        (9, _handler("C")), (10, _handler("D")),
                        (11, _handler("E"))])
        holder, _tail = _holder(chain)
        holder.global_slot = 7
        try:
            link_node(holder, 0x00, 1)
        except ValueError:
            pass
        else:
            raise AssertionError("int-subclass slot value accepted")
        holder, _tail = _holder(_std_chain())
        holder.anchor_addr = bad
        try:
            link_node(holder, 0x00, 1)
        except ValueError:
            pass
        else:
            raise AssertionError("int-subclass anchor accepted")


def test_exact_shapes_and_bool_outcomes():
    # A Holder/Node subclass spells the fields it yields, a
    # non-callable handler crashes raw, and "false"/[0]/2 spell
    # the c98 / 17b2 outcomes through truthiness.
    class LyingHolder(Holder):
        pass

    class LyingNode(Node):
        pass

    def refuses(fn):
        try:
            fn()
        except ValueError:
            return
        raise AssertionError("malformed shape accepted")

    holder, _tail = _holder(_std_chain())
    holder.__class__ = LyingHolder
    refuses(lambda: link_node(holder, 0x00, 1))
    holder, _tail = _holder(LyingNode(slot_id="A", slot_fn=_handler("A")))
    refuses(lambda: link_node(holder, 0x00, 1))
    chain = _chain([("A", None), ("B", _handler("B")),
                    ("C", _handler("C")), ("D", _handler("D")),
                    ("E", _handler("E"))])
    holder, _tail = _holder(chain)
    refuses(lambda: link_node(holder, 0x00, 1))
    for bad in ("false", [0], 2, None):
        holder, _tail = _holder(_std_chain())
        holder.c98_nonzero = bad
        refuses(lambda h=holder: link_node(h, 0x00, 1))
        holder, _tail = _holder(_std_chain())
        holder.flag_17b2_zero = bad
        refuses(lambda h=holder: link_node(h, 0x00, 1))
    holder, _tail = _holder(_std_chain(), slot480_same=False)
    holder.slot480_fn = None
    refuses(lambda: link_node(holder, 0x00, 1))
    holder, _tail = _holder(_std_chain())
    holder.anchor_tail = LyingNode()
    refuses(lambda: link_node(holder, 0x00, 1))
    # Unread arms stay unread: the 17b2 flag on the divergent
    # slot480 arm.
    holder, _tail = _holder(_std_chain(), slot480_same=False)
    holder.flag_17b2_zero = "false"
    assert link_node(holder, 0x00, 1).f08 == "slot480-result"


def test_deleted_modelled_fields_refuse_cleanly():
    # A field deleted after construction crashed raw with
    # AttributeError instead of refusing like every other
    # malformed spelling. Unread arms stay unread.
    def refuses(fn):
        try:
            fn()
        except ValueError:
            return
        raise AssertionError("deleted field accepted")

    for name in ("chain_head", "global_slot", "freed", "mutex_calls",
                 "c98_nonzero", "slot480_value", "slot480_global",
                 "flag_17b2_zero", "obj68_108", "anchor_tail",
                 "anchor_addr", "count"):
        holder, _tail = _holder(_std_chain())
        delattr(holder, name)
        refuses(lambda h=holder: link_node(h, 0x00, 1))
    holder, _tail = _holder(_std_chain(), slot480_same=False)
    del holder.slot480_fn
    refuses(lambda: link_node(holder, 0x00, 1))
    holder, _tail = _holder(_std_chain(), flag_17b2_zero=True)
    del holder.obj68_120
    refuses(lambda: link_node(holder, 0x00, 1))
    holder, _tail = _holder(_std_chain())
    del holder.destroyed
    holder.c98_nonzero = False
    refuses(lambda: link_node(holder, 0x00, 1))
    chain = _std_chain()
    del chain.slot_id
    holder, _tail = _holder(chain)
    refuses(lambda: link_node(holder, 0x00, 1))
    chain = _chain([("G", _handler("A")), ("B", _handler("B"))])
    del chain.next
    holder, _tail = _holder(chain)
    refuses(lambda: link_node(holder, 0x00, 1))
    chain = _std_chain()
    del chain.slot_fn
    holder, _tail = _holder(chain)
    refuses(lambda: link_node(holder, 0x00, 1))
    # The fifth node's slot_id is never compared, and the 17b2
    # fields are unread on the divergent slot480 arm: deleting
    # those still links.
    chain = _chain([("G", _handler("A")), ("G", _handler("B")),
                    ("G", _handler("C")), ("G", _handler("D")),
                    ("G", _handler("E"))])
    fifth = chain.next.next.next.next
    del fifth.slot_id
    holder, _tail = _holder(chain, slot480_same=False)
    del holder.flag_17b2_zero
    del holder.obj68_108
    del holder.obj68_120
    assert link_node(holder, 0x00, 1) is not None

def test_respelled_field_keys_refuse():
    # A str-subclass key hash-equal to a field name is not the
    # stored field: respelled holder/chain fields refuse on the
    # arm that reads them, and unread arms stay unread.
    class Resp(str):
        pass

    def respell(obj, name):
        obj.__dict__[Resp(name)] = obj.__dict__.pop(name)
        return obj

    def refuses(fn):
        try:
            fn()
        except ValueError:
            return
        raise AssertionError("respelled field accepted")

    for name in ("chain_head", "global_slot", "freed", "mutex_calls",
                 "c98_nonzero", "slot480_value", "slot480_global",
                 "flag_17b2_zero", "obj68_108", "anchor_tail",
                 "anchor_addr", "count"):
        holder, _tail = _holder(_std_chain())
        respell(holder, name)
        refuses(lambda h=holder: link_node(h, 0x00, 1))
    chain = _std_chain()
    respell(chain, "slot_id")
    holder, _tail = _holder(chain)
    refuses(lambda: link_node(holder, 0x00, 1))
    chain = _std_chain()
    respell(chain, "slot_fn")
    holder, _tail = _holder(chain)
    refuses(lambda: link_node(holder, 0x00, 1))
    chain = _chain([("G", _handler("A")), ("B", _handler("B"))])
    respell(chain, "next")
    holder, _tail = _holder(chain)
    refuses(lambda: link_node(holder, 0x00, 1))
    # The fifth node's slot_id is never compared, and the 17b2
    # fields are unread on the divergent slot480 arm.
    chain = _chain([("G", _handler("A")), ("G", _handler("B")),
                    ("G", _handler("C")), ("G", _handler("D")),
                    ("G", _handler("E"))])
    respell(chain.next.next.next.next, "slot_id")
    holder, _tail = _holder(chain, slot480_same=False)
    respell(holder, "flag_17b2_zero")
    respell(holder, "obj68_108")
    respell(holder, "obj68_120")
    assert link_node(holder, 0x00, 1).f08 == "slot480-result"
    holder, _tail = _holder(_std_chain())
    assert link_node(holder, 0x00, 1).f08 == "via-108"
    assert holder.count == 1


def test_slot_eq_never_invokes_foreign_eq():
    # Opaque slot spellings must not run their own __eq__: a
    # str subclass lying True made a divergent first slot read
    # as the global "G" (walk skipped its handler) and a
    # divergent slot480 value read as its global (slot480
    # function skipped); an exploding __eq__ crashed raw.
    class LyingStr(str):
        def __eq__(self, other):
            return True

        __hash__ = str.__hash__

    class ExplodingStr(str):
        def __eq__(self, other):
            raise RuntimeError("boom")

        __hash__ = str.__hash__

    class Exploding:
        def __eq__(self, other):
            raise RuntimeError("boom")

    for bad in (LyingStr("A"), ExplodingStr("A"), Exploding()):
        chain = _chain([(bad, _handler("A"))]
                       + [(t, _handler(t)) for t in "BCDE"])
        holder, _tail = _holder(chain)
        node = link_node(holder, 0x41, 1)
        assert node is not None
        assert [h.calls for h in _handlers_of(chain)] == \
            [["A"], [], [], [], []], bad
    holder, _tail = _holder(_std_chain())
    holder.slot480_value = LyingStr("OTHER")
    assert link_node(holder, 0x41, 1).f08 == "slot480-result"
    holder, _tail = _holder(_std_chain())
    holder.slot480_value = ExplodingStr("OTHER")
    assert link_node(holder, 0x41, 1).f08 == "slot480-result"
    # Exact str spellings still compare by value: a full "G"
    # chain still walks to the fifth node, and an equal
    # slot480 spelling still selects the +0x108 field.
    chain = _chain([("G", _handler(t)) for t in "ABCDE"])
    holder, _tail = _holder(chain)
    assert link_node(holder, 0x41, 1).f08 == "via-108"
    assert [h.calls for h in _handlers_of(chain)] == \
        [[], [], [], [], ["E"]]
