"""Tests for node #115 chain-walk getters 0x5eee5d0/0x5eee660/0x5eee6f0
with head helper 0x5eee5b0.

Run under pytest when available, or directly: python3 tests/test_chain_walk_getters_115.py
(pytest is not installed on this VM, so the __main__ runner below is the honest path.)
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import chain_walk_getters_115 as tool0315  # noqa: E402
from chain_walk_getters_115 import SENTINELS, head_value, run_getter

SENT = 0x5D2EFC0  # the slot-0x70 sentinel value; other slots use their own


def node(slot_id, value, nxt=None):
    return {"slot_id": slot_id, "handler": lambda n, v=value: v, "next": nxt}


def chain(slots, values):
    head = None
    for slot_id, value in reversed(list(zip(slots, values))):
        head = node(slot_id, value, head)
    return head


def outer(head):
    return {"member788": {"head6b0": head}}


def run(head, slot_offset=0x70):
    out = ["untouched"]
    ret = run_getter(outer(head), slot_offset, out)
    return ret, out[0]


def test_head_projection():
    assert head_value(outer(None)) is None
    n = node(1, "x")
    assert head_value(outer(n)) is n


def test_null_head_returns_zero_without_writing():
    assert run(None) == (0, "untouched")


def test_head_slot_differs_from_sentinel_invoked_immediately():
    assert run(node(0x1111, "first")) == (1, "first")


def test_head_slot_compared_at_qword_width():
    # The slot is the qword at vtable + SLOT: a head slot value
    # differing from the sentinel only above bit 63 is the same
    # qword, so the walk continues to the second node instead of
    # invoking the head.
    head = chain([SENT + 2 ** 64, 0x2222], ["default", "second"])
    assert run(head) == (1, "second")
    head = chain([SENT - 2 ** 64, 0x2222], ["default", "second"])
    assert run(head) == (1, "second")


def test_later_slot_compared_at_qword_width():
    # Same qword-width compare against prev on later nodes: the
    # second node's slot equals the sentinel as a qword, so the
    # third node is the first differing slot.
    head = chain([SENT, SENT + 2 ** 64, 0x3333], ["a", "b", "third"])
    assert run(head) == (1, "third")


def test_differ_at_second_node():
    head = chain([SENT, 0x2222], ["default", "second"])
    assert run(head) == (1, "second")


def test_differ_at_third_node():
    head = chain([SENT, SENT, 0x3333], ["a", "b", "third"])
    assert run(head) == (1, "third")


def test_differ_at_fourth_node():
    head = chain([SENT, SENT, SENT, 0x4444], ["a", "b", "c", "fourth"])
    assert run(head) == (1, "fourth")


def test_all_equal_falls_through_to_fifth_node():
    head = chain([SENT, SENT, SENT, SENT, 0x5555], ["a", "b", "c", "d", "fifth"])
    assert run(head) == (1, "fifth")


def test_fifth_node_called_even_when_it_matches():
    head = chain([SENT, SENT, SENT, SENT, SENT], ["a", "b", "c", "d", "fifth"])
    assert run(head) == (1, "fifth")


def test_handler_receives_the_invoked_node():
    seen = []
    n1 = {"slot_id": SENT, "handler": lambda n: seen.append("n1"), "next": None}
    n2 = {"slot_id": 0x7777, "handler": lambda n: seen.append("n2"), "next": None}
    n1["next"] = n2
    assert run(n1) == (1, None)
    assert seen == ["n2"]


def test_other_slots_use_their_own_sentinels():
    assert SENTINELS == {0x70: 0x5D2EFC0, 0x78: 0x5D2EF10, 0x98: 0x5D2F070}
    # Slot 0x78: head slot equal to the 0x78 sentinel, second differs.
    head = chain([0x5D2EF10, 0x8888], ["a", "second78"])
    assert run(head, 0x78) == (1, "second78")
    # Slot 0x98: head slot differs from the 0x98 sentinel at once.
    assert run(node(0x9999, "first98"), 0x98) == (1, "first98")


def test_chain_exhaustion_refuses():
    head = chain([SENT, SENT], ["a", "b"])
    try:
        run(head)
    except ValueError:
        pass
    else:
        raise AssertionError("exhausted chain should raise ValueError")


def test_missing_fields_raise():
    try:
        head_value({})
    except KeyError:
        pass
    else:
        raise AssertionError("head_value should raise KeyError")
    try:
        run_getter({}, 0x70, ["x"])
    except KeyError:
        pass
    else:
        raise AssertionError("run_getter should raise KeyError")


def test_packet_files_exist():
    root = Path(__file__).resolve().parents[1]
    packet = root / "research" / "work-items" / "RE-001-chain-walk-getters-115"
    for name in ("records.json", "README.md", "MANIFEST.sha256", "frames.txt",
                 "relocations.txt", "verify.py", "export_excerpts.py", "census.py",
                 "head_0x5eee5b0.objdump", "getter70_0x5eee5d0.objdump",
                 "getter78_0x5eee660.objdump", "getter98_0x5eee6f0.objdump"):
        assert (packet / name).is_file(), f"missing packet file {name}"
    assert (root / "tools" / "chain_walk_getters_115.py").is_file()



def test_head_and_slot_values_at_qword_width():
    # Wide-zero head is null: return 0, out untouched.
    out = ["untouched"]
    assert run_getter(outer(1 << 64), 0x70, out) == 0
    assert out == ["untouched"]
    # Handler result stores as a qword; bool slot/handler refuse.
    head = node(1, (1 << 64) + 7)
    assert run(head) == (1, 7)
    for bad in (node(True, 7), node(1, True), node(1, 1.5)):
        try:
            run(bad)
            raise AssertionError("bool value did not raise")
        except ValueError:
            pass
    # Wide-zero next exhausts the chain like a null link.
    head = node(SENT, 7, nxt=1 << 64)
    try:
        run(head)
        raise AssertionError("wide-zero next did not raise")
    except ValueError:
        pass

def test_inexact_shapes_refuse():
    # The slot offset is an exact vtable offset (112.0 hashed
    # and compared equal to 0x70 and selected its sentinel),
    # the outer/member/node records are plain dicts, the
    # invoked slot is callable, and out is the documented
    # one-element list (a dict silently took the store at
    # key 0 and an empty list crashed raw after the handler
    # ran). Inexact shapes refuse with ValueError; the
    # null-head path still never touches out, a non-winning
    # node's handler stays unread, and an unknown exact
    # offset keeps its KeyError.
    class SubDict(dict):
        pass

    class SubInt(int):
        pass

    out = {}
    assert run_getter(outer(None), 0x70, out) == 0
    assert out == {}
    head = {"slot_id": SENT, "handler": 5, "next": node(2, "y")}
    assert run(head) == (1, "y")
    try:
        run(node(1, "x"), slot_offset=0x71)
    except KeyError:
        pass
    else:
        raise AssertionError("unknown offset should keep KeyError")
    for bad in (
        lambda: run(node(1, "x"), slot_offset=112.0),
        lambda: run(node(1, "x"), slot_offset=True),
        lambda: run(node(1, "x"), slot_offset="p"),
        lambda: run_getter([], 0x70, [None]),
        lambda: run_getter({"member788": []}, 0x70, [None]),
        lambda: run([]),
        lambda: run("ab"),
        lambda: run(SubDict(node(1, "x"))),
        lambda: run({"slot_id": 1, "handler": 5, "next": None}),
        lambda: run_getter(outer(node(1, "x")), 0x70, {}),
        lambda: run_getter(outer(node(1, "x")), 0x70, []),
        lambda: run_getter(outer(node(1, "x")), 0x70, (None,)),
        lambda: run(node(1, SubInt(7))),
    ):
        try:
            bad()
        except ValueError:
            pass
        else:
            raise AssertionError("inexact shape accepted")


def test_exact_documented_key_sets():
    # Extra keys beside the documented outer/member/node shapes
    # refuse; an unvisited next node stays unread.
    for bad in (lambda: head_value(
                    {"member788": {"head6b0": None}, "extra": 1}),
                lambda: head_value(
                    {"member788": {"head6b0": None, "extra": 1}}),
                lambda: run_getter(
                    outer(dict(node(SENT + 1, 7), extra=1)),
                    0x70, [None])):
        try:
            bad()
        except ValueError:
            pass
        else:
            raise AssertionError("extra key accepted")
    winner = node(SENT + 1, 7, {"extra": 1})
    assert run(winner) == (1, 7)


def test_sentinels_pinned_and_out_survives_handler():
    # The sentinels are the pinned .got RELATIVE addends: rewriting,
    # deleting, or adding an entry must not change which slot a
    # later walk treats as the default or invent a fourth offset.
    import operator
    for mutate in (lambda: operator.setitem(SENTINELS, 0x70, 1),
                   lambda: operator.delitem(SENTINELS, 0x70),
                   lambda: operator.setitem(SENTINELS, 0x71, 1)):
        try:
            mutate()
        except TypeError:
            pass
        else:
            raise AssertionError("SENTINELS mutation accepted")
    assert SENTINELS == {0x70: 0x5D2EFC0, 0x78: 0x5D2EF10,
                         0x98: 0x5D2F070}
    head = chain([SENT, 0x2222], ["default", "second"])
    assert run(head) == (1, "second")
    try:
        run(node(1, "x"), slot_offset=0x71)
    except KeyError:
        pass
    else:
        raise AssertionError("unknown offset should keep KeyError")
    # A handler that resizes out while it runs leaves no valid
    # store target: refuse with ValueError instead of crashing raw
    # with IndexError (cleared list) or storing into a longer list.
    for resize in (lambda out: out.clear(),
                   lambda out: out.pop(),
                   lambda out: out.append("extra"),
                   lambda out: out.extend(["extra"]),
                   lambda out: out.__delitem__(0),
                   lambda out: out.__setitem__(slice(None), [1, 2])):
        out = ["untouched"]
        bad = {"slot_id": 1,
               "handler": lambda n, r=resize, o=out: (r(o), 7)[1],
               "next": None}
        try:
            run_getter(outer(bad), 0x70, out)
        except ValueError:
            pass
        else:
            raise AssertionError("resized out accepted: %r" % (out,))
    # A handler that leaves out alone still stores normally.
    assert run(node(1, 7)) == (1, 7)


def test_handler_decimal_fraction_results_refused():
    # Decimal/Fraction compare equal to qwords (Decimal(0) and
    # Fraction(0) to null, Decimal(1)/Fraction(1) to 1), so like
    # bool/float/complex they must refuse with out untouched
    # instead of being stored as opaque tokens.
    from decimal import Decimal
    from fractions import Fraction
    for bad in (Decimal(0), Decimal(1), Fraction(0, 1),
                Fraction(1, 1)):
        out = ["untouched"]
        try:
            run_getter(outer(node(1, bad)), 0x70, out)
        except ValueError:
            pass
        else:
            raise AssertionError(
                "Decimal/Fraction handler result accepted: %r" % (bad,))
        assert out == ["untouched"]
    assert run(node(1, 7)) == (1, 7)


def test_pinned_constants_refused_0315():
    # MAX_NODES=1 called the head unconditionally even
    # when its slot equalled the sentinel (and =0 fell
    # through to the raw unreachable AssertionError);
    # MASK64=255 masked the sentinel slot to 0xc0 and
    # invoked the head instead of walking on; a rebound
    # SENTINELS table made slot 0x1111 the default.
    names = ('SENTINELS', 'MASK64', 'MAX_NODES')
    saved = {name: getattr(tool0315, name) for name in names}
    bad = {'SENTINELS': {0x70: 0x1111, 0x78: 0x5D2EF10,
                         0x98: 0x5D2F070},
           'MASK64': 255, 'MAX_NODES': 1}
    try:
        for field in names:
            setattr(tool0315, field, bad[field])
            try:
                run(chain([SENT, 0x2222], ["default", "second"]))
            except ValueError as exc:
                assert 'not the pinned value' in str(exc), field
            else:
                raise AssertionError('tampered %s accepted' % field)
            finally:
                setattr(tool0315, field, saved[field])
        del tool0315.MAX_NODES
        try:
            run(node(1, "first"))
        except ValueError as exc:
            assert 'not the pinned value' in str(exc)
        else:
            raise AssertionError('deleted MAX_NODES accepted')
    finally:
        for name, value in saved.items():
            setattr(tool0315, name, value)
    assert run(chain([SENT, 0x2222],
                     ["default", "second"])) == (1, "second")
    assert run(node(0x1111, "first")) == (1, "first")


def main():
    tests = [(k, v) for k, v in sorted(globals().items())
             if k.startswith("test_") and callable(v)]
    for name, fn in tests:
        fn()
        print(f"PASS {name}")
    print(f"{len(tests)} tests passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
