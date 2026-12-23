"""Tests for the node #115 chain-length getter model.

Covers the counter, the forwarding stub, and the getter end to end,
plus packet checks on research/work-items/RE-001-chain-length-getter-115.
Runs under plain python3 (pytest is not installed on this VM):

  python3 tests/test_chain_length_getter_115.py
"""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import chain_length_getter_115 as tool0245  # noqa: E402
from chain_length_getter_115 import (  # noqa: E402
    chain_length,
    chain_length_getter,
    forwarding_stub,
)

PACKET_DIR = Path(__file__).resolve().parents[1] / \
    "research" / "work-items" / "RE-001-chain-length-getter-115"


def test_self_loop_returns_zero():
    assert chain_length("h", {"h": "h"}) == 0


def test_two_node_cycle_returns_one():
    assert chain_length("h", {"h": "a", "a": "h"}) == 1


def test_four_node_cycle_returns_three():
    chain = {"h": "a", "a": "b", "b": "c", "c": "h"}
    assert chain_length("h", chain) == 3


def test_long_chain_counts_non_head_nodes():
    nodes = ["n%d" % i for i in range(100)]
    chain = {"h": nodes[0]}
    for cur, nxt in zip(nodes, nodes[1:] + ["h"]):
        chain[cur] = nxt
    assert chain_length("h", chain) == 100


def test_stub_forwards_counter_result():
    member = {"field28": "h"}
    chain = {"h": "a", "a": "h"}
    assert forwarding_stub(member, chain) == 1


def test_getter_end_to_end_stores_and_returns_one():
    outer = {"field788": {"field28": "h"}}
    chain = {"h": "a", "a": "b", "b": "h"}
    out = [None]
    assert chain_length_getter(outer, out, chain) == 1
    assert out[0] == 2


def test_getter_reads_field788_then_field28():
    outer = {"field788": {"field28": "x"}}
    chain = {"x": "x"}
    out = [None]
    assert chain_length_getter(outer, out, chain) == 1
    assert out[0] == 0


def test_non_returning_cycle_raises():
    chain = {"h": "a", "a": "b", "b": "a"}
    try:
        chain_length("h", chain)
    except ValueError:
        pass
    else:
        raise AssertionError("expected ValueError for a non-returning cycle")


def test_missing_link_raises():
    try:
        chain_length("h", {"h": "ghost"})
    except KeyError:
        pass
    else:
        raise AssertionError("expected KeyError for a missing link")


def test_packet_records():
    records = json.loads((PACKET_DIR / "records.json").read_text())
    assert records["task_id"] == "RE-001"
    starts = [w["start"] for w in records["windows"]]
    assert starts == ["0x5eeb610", "0x5d8c9a0", "0x5f70180"]
    # Semantic records only: no per-instruction mnemonic list.
    assert "instructions" not in records
    assert "mnemonics" not in records
    for name in ("function_0x5eeb610.txt", "function_0x5d8c9a0.txt",
                 "function_0x5f70180.txt"):
        assert (PACKET_DIR / name).exists()



def test_node_pointers_read_at_qword_width():
    chain = {0x1000: (1 << 64) + 0x2000, 0x2000: (1 << 64) + 0x1000}
    assert chain_length((1 << 64) + 0x1000, chain) == 1
    try:
        chain_length(0x1000, {0x1000: 0x1000,
                              (1 << 64) + 0x1000: 0x1000})
        raise AssertionError("masked node collision did not raise")
    except ValueError:
        pass

def test_float_pointer_does_not_alias_a_node():
    chain = {1: 2, 2: 1}
    for bad_head in (1.0, 2.0):
        try:
            chain_length(bad_head, chain)
            raise AssertionError("float head %r did not raise" % bad_head)
        except ValueError:
            pass
    try:
        chain_length(1, {1: 2.0, 2: 1})
        raise AssertionError("float link did not raise")
    except ValueError:
        pass


def test_getter_refuses_malformed_shapes():
    chain = {"h": "a", "a": "h"}
    outer = {"field788": {"field28": "h"}}
    for bad_out in ({}, [None, None], "x"):
        try:
            chain_length_getter(outer, bad_out, chain)
            raise AssertionError("bad out %r did not raise" % (bad_out,))
        except ValueError:
            pass
    try:
        chain_length("h", [("h", "h")])
        raise AssertionError("list chain did not raise")
    except ValueError:
        pass


def test_null_head_and_link_fault_instead_of_reading_null_records():
    # The counter reads [head + 0x1028] first and [node + 0x1028]
    # at each step, with no null check: a null head or link faults
    # (KeyError, like a missing link) instead of walking the record
    # filed under the null address. Only returning to the head
    # ends the walk, so null is not a terminator.
    for null in (None, 0, 1 << 64):
        for head, chain in (
                (null, {None: None, 0: 0}),
                (0x1000, {0x1000: null, None: 0x1000, 0: 0x1000})):
            try:
                chain_length(head, chain)
                raise AssertionError(
                    "null %r head/link did not raise" % (null,))
            except KeyError:
                pass
    # A null-address record the walk never reaches stays unread.
    assert chain_length(0x1000, {0x1000: 0x1000, 0: 0x9999}) == 0
    assert chain_length("h", {"h": "h", None: "ghost"}) == 0

    # Unreachable records stay unread even when two of their
    # spellings mask to one address, or a key is malformed: the
    # self-loop walk reads only the head record and returns 0.
    assert chain_length(0x1000, {0x1000: 0x1000, 0x2000: 0x2000,
                                 (1 << 64) + 0x2000: 0x2000}) == 0
    assert chain_length(0x1000, {0x1000: 0x1000, 2.5: 0x1000}) == 0


def test_lazy_lookup_preserves_opaque_and_reached_pointer_guards():
    class OpaqueToken:
        def __init__(self, hash_value):
            self.hash_value = hash_value
            self.comparisons = 0

        def __hash__(self):
            return self.hash_value

        def __eq__(self, other):
            self.comparisons += 1
            if not isinstance(other, OpaqueToken):
                raise AssertionError(
                    "unreachable opaque key compared with node")
            return self is other

    class IntAlias(int):
        pass

    # Different hashes make this an unrelated key under ordinary dict
    # lookup. A self-loop must return without invoking its equality.
    unreachable = OpaqueToken(hash("h") + 1)
    assert chain_length("h", {"h": "h", unreachable: "ghost"}) == 0
    assert unreachable.comparisons == 0

    # Lazy lookup must not hide guards for records the walk reaches.
    bad_chains = (
        {0x1000: 0x1000, (1 << 64) + 0x1000: 0x1000},
        {float(0x1000): 0x1000},
        {IntAlias(0x1000): 0x1000},
    )
    for bad_chain in bad_chains:
        try:
            chain_length(0x1000, bad_chain)
            raise AssertionError(
                "reached collision/malformed key did not raise")
        except ValueError:
            pass


def test_lying_text_token_does_not_spell_return_to_head():
    # A str-subclass link lies through __eq__/__ne__ that a
    # distinct node equals the head; exact text tokens and
    # identity-compared opaque tokens keep the walk honest.
    class LyingLink(str):
        def __eq__(self, other):
            return True
        def __ne__(self, other):
            return False
        __hash__ = str.__hash__
    assert chain_length("h", {"h": "a", "a": "h"}) == 1
    for chain in ({"h": LyingLink("a"), "a": "h"},
                  {LyingLink("h"): "h"}):
        try:
            chain_length("h", chain)
            raise AssertionError("lying text token did not raise")
        except ValueError:
            pass
    # An opaque token still names its node by identity.
    token = object()
    assert chain_length(token, {token: token}) == 0

def test_respelled_outer_and_member_keys_refuse():
    class Resp(str):
        pass
    chain = {"h": "h"}
    for outer in ({Resp("field788"): {"field28": "h"}},
                  {"field788": {Resp("field28"): "h"}}):
        out = [None]
        try:
            chain_length_getter(outer, out, chain)
        except KeyError:
            pass
        else:
            raise AssertionError("respelled field key accepted")
        assert out == [None]
    try:
        forwarding_stub({Resp("field28"): "h"}, chain)
    except KeyError:
        pass
    else:
        raise AssertionError("respelled field28 accepted")


def test_unhashable_container_pointer_spellings_refuse():
    # A list/dict/set/bytearray head or link is not a pointer
    # spelling: it used to reach _lookup and crash raw with
    # TypeError on hash(node). It must refuse with ValueError,
    # like the float/int-subclass/text-subclass spellings.
    class LyingList(list):
        pass

    for bad in ([], {}, {1}, bytearray(b"h"), LyingList()):
        for head, chain in ((bad, {}), ("h", {"h": bad})):
            try:
                chain_length(head, chain)
            except ValueError:
                continue
            raise AssertionError(
                "unhashable pointer accepted: %r" % (bad,))
    # Exact spellings and hashable opaque tokens still walk.
    token = object()
    assert chain_length(token, {token: token}) == 0
    assert chain_length("h", {"h": "h"}) == 0


def test_decimal_fraction_complex_pointer_spellings_refuse():
    # Decimal/Fraction/complex spellings hash/compare equal to the
    # integer address they alias exactly as floats do, and a zero
    # spelling is not the null qword: Decimal(0) head/link used to
    # pass _ptr and _is_null, walking a record filed under that
    # spelling instead of faulting/refusing like 0.0.
    from decimal import Decimal
    from fractions import Fraction

    for bad in (Decimal(0), Fraction(0), complex(0),
                Decimal(1), Fraction(1), 1 + 0j):
        for head, chain in ((bad, {bad: bad}), (1, {1: bad})):
            try:
                chain_length(head, chain)
            except ValueError:
                continue
            raise AssertionError(
                "numeric pointer spelling accepted: %r" % (bad,))
    # Exact int/str opaque controls are unchanged.
    assert chain_length(1, {1: 1}) == 0
    assert chain_length("h", {"h": "h"}) == 0


def test_pinned_qword_width_refused_0245():
    # MASK64 widened past 64 bits let head 2**64 name a
    # distinct self-loop node returning 0, instead of
    # wrapping to the null qword the counter faults on;
    # MASK64=255 masked head 0x1000 to null. Deleted, the
    # walk crashed raw with NameError.
    saved = tool0245.MASK64
    try:
        for bad in ((1 << 128) - 1, 255, 0):
            tool0245.MASK64 = bad
            for call in (
                    lambda: chain_length(1 << 64, {1 << 64: 1 << 64}),
                    lambda: forwarding_stub({"field28": 1}, {1: 1}),
                    lambda: chain_length_getter(
                        {"field788": {"field28": 1}}, [None], {1: 1})):
                try:
                    call()
                except ValueError as exc:
                    assert 'not the pinned value' in str(exc)
                else:
                    raise AssertionError('tampered MASK64 accepted')
        del tool0245.MASK64
        try:
            chain_length(1, {1: 1})
        except ValueError as exc:
            assert 'not the pinned value' in str(exc)
        else:
            raise AssertionError('deleted MASK64 accepted')
    finally:
        tool0245.MASK64 = saved
    assert chain_length(0x1000, {0x1000: 0x1000}) == 0
    out = [None]
    assert chain_length_getter(
        {"field788": {"field28": 1}}, out, {1: 1}) == 1
    assert out == [0]


def main():
    tests = [v for k, v in sorted(globals().items())
             if k.startswith("test_")]
    for test in tests:
        test()
    print("%d tests passed" % len(tests))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
