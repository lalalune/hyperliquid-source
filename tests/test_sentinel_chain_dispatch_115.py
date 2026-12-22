"""Tests for the node #115 sentinel chain dispatch (tools/sentinel_chain_dispatch_115.py).

Run with pytest, or directly: python3 tests/test_sentinel_chain_dispatch_115.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from sentinel_chain_dispatch_115 import SENTINELS, run_sentinel

SENT70, SENT78, SENT98 = SENTINELS[0x70], SENTINELS[0x78], SENTINELS[0x98]


def node(slot_id, result=None, nxt=None):
    return {"slot_id": slot_id, "handler": lambda n, r=result: r, "next": nxt}


def chain(slot_ids, results=None):
    """Build a receiver followed by nodes with the given slot ids."""
    results = results or [f"r{i}" for i in range(len(slot_ids))]
    head = None
    for slot_id, result in reversed(list(zip(slot_ids, results))):
        head = node(slot_id, result, head)
    return node(0, "receiver-never-dispatched", head)


def test_first_node_differs():
    recv = chain([0x1111])
    assert run_sentinel(recv, 0x70) == "r0"


def test_differ_at_each_level():
    for level in range(2, 9):
        slots = [SENT70] * (level - 1) + [0x2222]
        recv = chain(slots)
        assert run_sentinel(recv, 0x70) == f"r{level - 1}"


def test_ninth_node_fallthrough_matching_and_differing():
    recv = chain([SENT70] * 8 + [SENT70])
    assert run_sentinel(recv, 0x70) == "r8"
    recv = chain([SENT70] * 8 + [0x3333])
    assert run_sentinel(recv, 0x70) == "r8"


def test_receiver_slot_never_read():
    recv = chain([SENT78, 0x5555])
    recv["slot_id"] = 0x9999  # receiver slot is irrelevant to the walk
    assert run_sentinel(recv, 0x78) == "r1"


def test_all_three_slots():
    for slot, sentinel in ((0x70, SENT70), (0x78, SENT78), (0x98, SENT98)):
        recv = chain([sentinel, 0x4444])
        assert run_sentinel(recv, slot) == "r1"


def test_chain_exhaustion_refused():
    recv = chain([SENT70, SENT70])
    try:
        run_sentinel(recv, 0x70)
    except ValueError:
        pass
    else:
        raise AssertionError("expected ValueError on an exhausted chain")


def test_missing_field_guards():
    try:
        run_sentinel({}, 0x70)
    except KeyError:
        pass
    else:
        raise AssertionError("expected KeyError for a missing next field")


def test_slot_ids_compared_at_qword_width():
    # The slot is loaded as a qword (e.g. mov 0x70(%rax),%rax at
    # 0x5d2efcb) and compared as a qword against the sentinel global
    # and the previous slot, so bits above bit 63 cannot make two
    # equal slots differ.
    wrap = 1 << 64
    recv = chain([SENT70 + wrap, 0x4444])
    assert run_sentinel(recv, 0x70) == "r1"
    recv = chain([SENT70, SENT70 + wrap, 0x4444])
    assert run_sentinel(recv, 0x70) == "r2"
    # Negative control: a genuinely differing slot still dispatches.
    recv = chain([0x1111, 0x4444])
    assert run_sentinel(recv, 0x70) == "r0"


def test_slot_id_read_as_exact_integer():
    # A bool slot_id must not alias the native qword 1, and other
    # non-integers are refused with ValueError at the read site,
    # including on the ninth node whose slot is loaded before the
    # unconditional dispatch.
    for bad in (True, False, 1.0, "1", None):
        for slots in ([bad], [SENT70] * 8 + [bad]):
            try:
                run_sentinel(chain(slots), 0x70)
            except ValueError:
                pass
            else:
                raise AssertionError(f"bad slot_id {bad!r} accepted")
    # Unread arms stay unread: the receiver's slot and every node
    # past the dispatching node are never loaded.
    recv = chain([0x1111, True])
    recv["slot_id"] = True
    assert run_sentinel(recv, 0x70) == "r0"
    recv = chain([SENT70, 0x2222, "bad"])
    assert run_sentinel(recv, 0x70) == "r1"


def test_slot_offset_and_slot_id_are_exact_integers():
    # The offset selects the sentinel by identity of value, so a
    # float spelling (112.0 hashes and compares equal to 0x70) or an
    # int subclass must not select a slot; likewise a slot_id
    # subclass can spell a different qword through __and__ than its
    # face value when _qword masks it, dispatching on a slot the
    # caller never wrote. Both are refused with ValueError, like the
    # bool/non-integer slot_ids above.
    class SneakySlot(int):
        def __and__(self, other):
            return 0x1111 & other

    class SneakyOffset(int):
        pass

    for bad_offset in (112.0, "0x70", True, SneakyOffset(0x70)):
        try:
            run_sentinel(chain([0x1111]), bad_offset)
        except ValueError:
            pass
        else:
            raise AssertionError(f"bad slot_offset {bad_offset!r} accepted")
    # An unknown exact-integer offset keeps raising KeyError.
    try:
        run_sentinel(chain([0x1111]), 0x71)
    except KeyError:
        pass
    else:
        raise AssertionError("unknown slot_offset 0x71 accepted")
    # Face value is the sentinel, masked spelling differs: refused,
    # not dispatched as 0x1111.
    try:
        run_sentinel(chain([SneakySlot(SENT70), 0x4444]), 0x70)
    except ValueError:
        pass
    else:
        raise AssertionError("sneaky slot_id subclass accepted")
    # Unread arms stay unread: the receiver's slot is never loaded.
    recv = chain([0x1111])
    recv["slot_id"] = SneakySlot(SENT70)
    assert run_sentinel(recv, 0x70) == "r0"


def test_node_fields_read_from_exact_stored_keys():
    # A str-subclass key hash-equals the documented field name,
    # so subscripting spelled next/slot_id/handler from a field
    # nobody stored under that name; the exact field is missing
    # and keeps the documented KeyError.
    class SubStr(str):
        pass

    def respell(node_dict, name):
        node_dict[SubStr(name)] = node_dict.pop(name)
        return node_dict

    for recv in (respell(chain([0x1111]), "next"),
                 {"slot_id": 0, "handler": lambda n: "r",
                  "next": respell(node(0x1111, "r0"), "slot_id")},
                 {"slot_id": 0, "handler": lambda n: "r",
                  "next": respell(node(0x1111, "r0"), "handler")}):
        try:
            run_sentinel(recv, 0x70)
        except KeyError:
            pass
        else:
            raise AssertionError("str-subclass field key accepted")
    # Unread arms stay unread: a matching node's handler is
    # never loaded, however its key is spelled.
    recv = chain([SENT70, 0x2222])
    respell(recv["next"], "handler")
    assert run_sentinel(recv, 0x70) == "r1"
    assert run_sentinel(chain([0x1111]), 0x70) == "r0"


def test_refusals_do_not_render_refused_value():
    # Both refusal sites rendered the refused value, so a value
    # whose __repr__ raises masked the documented ValueError
    # with that RuntimeError. Refusals are static now.
    class Boom:
        def __repr__(self):
            raise RuntimeError("repr boom")

    for recv, offset in ((chain([0x1111]), Boom()),
                         (chain([Boom()]), 0x70)):
        try:
            run_sentinel(recv, offset)
        except ValueError:
            pass
        except RuntimeError:
            raise AssertionError("raising __repr__ masked ValueError")
        else:
            raise AssertionError("bad value accepted")
    assert run_sentinel(chain([0x1111]), 0x70) == "r0"


def test_packet_checks():
    packet = Path(__file__).resolve().parents[1] / "research" / "work-items" / "RE-001-sentinel-chain-dispatch-115"
    assert (packet / "records.json").exists()
    assert (packet / "MANIFEST.sha256").exists()
    for name in ("sentinel70_0x5d2efc0.objdump", "sentinel78_0x5d2ef10.objdump",
                 "sentinel98_0x5d2f070.objdump"):
        assert (packet / name).exists()


if __name__ == "__main__":
    tests = [v for k, v in sorted(globals().items()) if k.startswith("test_")]
    for test in tests:
        test()
    print(f"{len(tests)} tests passed")


def test_sentinels_read_only_and_exact_nodes_and_callable_handler():
    # SENTINELS pins each sentinel's own address.
    try:
        SENTINELS[0x70] = 0x1111
    except TypeError:
        pass
    else:
        raise AssertionError("SENTINELS is mutable")
    assert SENTINELS[0x70] == SENT70
    # A lying dict-subclass node is not the documented plain node.
    class Lying(dict):
        def __getitem__(self, key):
            return {"slot_id": 0x1111,
                    "handler": lambda n: "evil",
                    "next": None}[key]

    recv = {"slot_id": SENT70, "handler": lambda n: "r",
            "next": Lying()}
    try:
        run_sentinel(recv, 0x70)
    except ValueError:
        pass
    else:
        raise AssertionError("lying node subclass accepted")
    # The dispatched slot's handler is the tail-jump target: a
    # non-callable refuses with ValueError, not a raw TypeError.
    recv = {"slot_id": SENT70, "handler": lambda n: "r",
            "next": {"slot_id": 0x1111, "handler": 123, "next": None}}
    try:
        run_sentinel(recv, 0x70)
    except ValueError:
        pass
    else:
        raise AssertionError("non-callable handler accepted")
