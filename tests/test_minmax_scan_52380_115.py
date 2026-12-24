"""Tests for tools/minmax_scan_52380_115.py (node #115, RE-001).

pytest is not installed on this VM, so verify.py invokes each test_*
function directly.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from minmax_scan_52380_115 import OutOfRange, quotient, run, scan_list, walk_chain


def _scan(nodes, root="root"):
    return scan_list(nodes, root)


def test_empty_list_emits_zero_and_skips_walk():
    nodes = {"root": {"next": "root", "a": 0, "b": 0, "flag": 0}}
    result = run(nodes, "root", {}, None, "sentinel")
    assert result["emit"] == (0, 0)
    assert result["quotient"] is None
    assert result["walk"] == "skipped"
    assert result["temp_builder"] == "default"
    assert result["out"] == {"dword0": 0, "word4": 0, "qword8": 0}


def test_flagged_and_zero_nodes_skipped():
    nodes = {
        "root": {"next": "n1", "a": 0, "b": 0, "flag": 0},
        "n1": {"next": "n2", "a": 5, "b": 9, "flag": 1},
        "n2": {"next": "n3", "a": 0, "b": 7, "flag": 0},
        "n3": {"next": "n4", "a": 0, "b": 0, "flag": 0},
        "n4": {"next": "root", "a": 4, "b": 4, "flag": 0},
    }
    # 0x5d523f7..0x5d523fa (cmp %rcx,%rdx; cmovb %rcx,%rdx) computes
    # unsigned max(a, b): n2 yields max(0, 7) = 7 (included), n3 yields
    # max(0, 0) = 0 (skipped), n4 yields 4.
    assert _scan(nodes) == (4, 7)
    all_zero = {
        "root": {"next": "z1", "a": 0, "b": 0, "flag": 0},
        "z1": {"next": "root", "a": 0, "b": 0, "flag": 0},
    }
    assert _scan(all_zero) is None


def test_scan_min_max():
    nodes = {
        "root": {"next": "n1", "a": 0, "b": 0, "flag": 0},
        "n1": {"next": "n2", "a": 10, "b": 3, "flag": 0},
        "n2": {"next": "n3", "a": 8, "b": 8, "flag": 0},
        "n3": {"next": "n4", "a": 20, "b": 6, "flag": 0},
        "n4": {"next": "root", "a": 2, "b": 15, "flag": 0},
    }
    # Per-node max(a, b): 10, 8, 20, 15 -> running (min, max) = (8, 20).
    assert _scan(nodes) == (8, 20)


def test_quotient_arithmetic():
    assert quotient(1) == 1
    assert quotient(100) == 1
    assert quotient(101) == 2
    assert quotient(12345) == 124
    assert quotient(10 ** 12) == 10 ** 10
    assert quotient(2 ** 64 - 1) == 0


def test_walk_finds_kind3_via_next():
    nodes = {
        "h": {"kind": 4, "nxt": "k", "down": None},
        "k": {"kind": 3, "nxt": None, "down": None},
    }
    assert walk_chain(nodes, "h", "sentinel") == ("found", "k")


def test_walk_throws_on_null_head():
    try:
        walk_chain({}, None, "sentinel")
    except OutOfRange:
        return
    raise AssertionError("null head did not throw")


def test_walk_throws_on_kind4():
    nodes = {"h": {"kind": 4, "nxt": None, "down": None}}
    try:
        walk_chain(nodes, "h", "sentinel")
    except OutOfRange:
        return
    raise AssertionError("kind-4 end node did not throw")


def test_walk_throws_at_sentinel():
    nodes = {"h": {"kind": 1, "nxt": None, "down": None}}
    try:
        walk_chain(nodes, "h", "sentinel")
    except OutOfRange:
        return
    raise AssertionError("backup to sentinel did not throw")


def test_walk_descends_then_finds():
    nodes = {
        "h": {"kind": 1, "nxt": None, "down": "d"},
        "d": {"kind": 2, "nxt": "s", "down": None},
        "s": {"kind": 0, "nxt": None, "down": None},
    }
    # h descends to d (kind 2, down null) -> backs up to sentinel? No:
    # d's down is null, so the walk checks rdx, which is still the
    # sentinel -> throws. Use a next-step instead:
    nodes2 = {
        "h": {"kind": 1, "nxt": None, "down": "d"},
        "d": {"kind": 3, "nxt": "s", "down": None},
        "s": {"kind": 0, "nxt": None, "down": None},
    }
    assert walk_chain(nodes2, "h", "sentinel") == ("found", "d")
    try:
        walk_chain(nodes, "h", "sentinel")
    except OutOfRange:
        return
    raise AssertionError("descent to null down did not throw")


def test_full_run_found_path():
    scan = {
        "root": {"next": "n1", "a": 0, "b": 0, "flag": 0},
        "n1": {"next": "root", "a": 50, "b": 40, "flag": 0},
    }
    walk = {"w": {"kind": 2, "nxt": None, "down": None}}
    # w has kind 2 and null down, so the walk backs up to the sentinel
    # and throws; give it a kind-3 node with a next link instead.
    walk = {"w": {"kind": 3, "nxt": "v", "down": None},
            "v": {"kind": 0, "nxt": None, "down": None}}
    result = run(scan, "root", walk, "w", "sentinel")
    assert result["emit"] == (50, 50)
    assert result["quotient"] == 1
    assert result["walk"] == ("found", "w")
    assert result["temp_builder"] == "found"


def test_all_ones_minimum_takes_empty_path():
    top = (1 << 64) - 1
    for a, b in ((top, top), (top, 7), (7, top)):
        scan = {"root": {"next": 1},
                1: {"next": "root", "a": a, "b": b, "flag": 0}}
        assert _scan(scan) is None
        result = run(scan, "root", {}, None, "sentinel")
        assert result["emit"] == (0, 0)
        assert result["quotient"] is None
        assert result["walk"] == "skipped"
        assert result["temp_builder"] == "default"


def test_scan_unsigned_boundaries():
    top = (1 << 64) - 1
    fields = (0, 1, 2, 3, (1 << 63) - 1, 1 << 63, top - 1, top, -1, -2, top + 1, top + 8)
    for a in fields:
        for b in fields:
            for flag in (0, 1, -1, 256):
                for tail in (None, 3, top):
                    scan = {"root": {"next": 1},
                            1: {"next": "root", "a": a, "b": b, "flag": flag}}
                    values = []
                    if flag % 256 == 0:
                        values.append(sorted((a % (1 << 64), b % (1 << 64)))[1])
                    if tail is not None:
                        scan[1]["next"] = 2
                        scan[2] = {"next": "root", "a": tail, "b": tail, "flag": 0}
                        values.append(tail)
                    ordered = sorted(v for v in values if v)
                    expected = None if not ordered or ordered[0] == top else (ordered[0], ordered[-1])
                    assert _scan(scan) == expected, (a, b, flag, tail)


def test_full_run_wrap_corner_skips_walk():
    # A value one below the all-ones sentinel still reaches add $99.
    value = (1 << 64) - 2
    scan = {
        "root": {"next": "n1", "a": 0, "b": 0, "flag": 0},
        "n1": {"next": "root", "a": value, "b": value, "flag": 0},
    }
    result = run(scan, "root", {}, None, "sentinel")
    assert result["emit"] == (value, value)
    assert result["quotient"] == 0
    assert result["walk"] == "skipped-wrap"
    assert result["temp_builder"] == "default"


def test_fields_read_at_native_width():
    # flag is the byte at +0x3d (movzbl/test %sil): 0x100 and -256
    # read as 0 and qualify; -255 reads as 1 and is skipped. The
    # +0x658/+0x660 pair are qwords: 2**64+10 reads as 10 and -1
    # reads as 2**64-1, so the unsigned maxima are 10 and 2**64-1.
    nodes = {
        "root": {"next": "n1", "a": 0, "b": 0, "flag": 0},
        "n1": {"next": "n2", "a": 2 ** 64 + 10, "b": 3, "flag": 0x100},
        "n2": {"next": "n3", "a": 1, "b": 1, "flag": -255},
        "n3": {"next": "root", "a": -1, "b": 7, "flag": -256},
    }
    assert _scan(nodes) == (10, (1 << 64) - 1), _scan(nodes)
    # kind is the byte at +0x20 (cmpb $0x2 / cmpb $0x3): 0x100
    # reads as 0 and descends, 0x103 reads as 3, steps via +0x10,
    # and is then the found end node (kind byte 3, not above 3).
    walk = {
        "h": {"kind": 0x100, "nxt": None, "down": "d"},
        "d": {"kind": 0x103, "nxt": "s", "down": None},
        "s": {"kind": 0x102, "nxt": None, "down": None},
    }
    assert walk_chain(walk, "h", "sentinel") == ("found", "d")



def test_native_width_exactness():
    # Flag/kind bytes and the a/b qwords: bool must not alias 1; a
    # flagged node's pair is unread.
    flagged = {"root": {"next": "n1", "a": 0, "b": 0, "flag": 0},
               "n1": {"next": "root", "a": True, "b": True, "flag": 1}}
    assert scan_list(flagged, "root") is None
    for nodes in (
            {"root": {"next": "n1", "a": 0, "b": 0, "flag": 0},
             "n1": {"next": "root", "a": True, "b": 5, "flag": 0}},
            {"root": {"next": "n1", "a": 0, "b": 0, "flag": 0},
             "n1": {"next": "root", "a": 5, "b": 5, "flag": True}}):
        try:
            scan_list(nodes, "root")
        except ValueError:
            pass
        else:
            raise AssertionError("bool native field not refused")
    for fn in (lambda: quotient(True),
               lambda: walk_chain({"h": {"kind": True, "nxt": None,
                                         "down": None}}, "h", "s")):
        try:
            fn()
        except ValueError:
            pass
        else:
            raise AssertionError("bool native field not refused")

def test_inexact_containers_refuse():
    # The node maps and node entries are modelled objects: dict
    # subclasses spell node fields, non-mappings fault raw.
    class LyingDict(dict):
        def __getitem__(self, k):
            return {"next": 0, "flag": 0, "a": 1, "b": 1}[k]

    def refuses(fn):
        try:
            fn()
        except ValueError:
            return
        raise AssertionError("expected ValueError for inexact container")

    nodes = {0: {"next": 1}, 1: {"next": 0, "flag": 0, "a": 9, "b": 4}}
    refuses(lambda: scan_list({0: {"next": 1}, 1: LyingDict()}, 0))
    refuses(lambda: scan_list([{"next": 0}], 0))
    refuses(lambda: walk_chain({1: LyingDict()}, 1, 99))
    assert scan_list(nodes, 0) == (9, 9)


def test_ids_read_exactly_and_missing_nodes_refuse():
    # Node ids are opaque tokens: a str subclass spelling
    # return-to-root through __eq__, a float/bool alias of an
    # integer id, and an unhashable link must not name a node;
    # a missing node or field refuses with ValueError instead
    # of a raw KeyError/TypeError.
    class LyingStr(str):
        def __eq__(self, other):
            return True

        def __hash__(self):
            return hash("root")

    def refuses(fn):
        try:
            fn()
        except ValueError:
            return
        raise AssertionError("expected ValueError for inexact id")

    honest = {"root": {"next": "n1", "a": 0, "b": 0, "flag": 0},
              "n1": {"next": "root", "a": 5, "b": 5, "flag": 0}}
    assert scan_list(honest, "root") == (5, 5)
    lying = {"root": {"next": LyingStr("n1"), "a": 0, "b": 0,
                      "flag": 0},
             "n1": {"next": "root", "a": 5, "b": 5, "flag": 0}}
    refuses(lambda: scan_list(lying, "root"))
    refuses(lambda: scan_list(
        {1: {"next": 2, "a": 0, "b": 0, "flag": 0},
         2: {"next": 1, "a": 5, "b": 5, "flag": 0}}, 1.0))
    refuses(lambda: scan_list(
        {"root": {"next": "ghost", "a": 0, "b": 0, "flag": 0}},
        "root"))
    refuses(lambda: scan_list(
        {"root": {"next": ["n1"], "a": 0, "b": 0, "flag": 0}},
        "root"))
    refuses(lambda: scan_list(
        {"root": {"next": "n1", "a": 0, "b": 0, "flag": 0},
         "n1": {"next": "root", "a": 5, "b": 5}}, "root"))
    refuses(lambda: walk_chain(
        {1: {"kind": 4, "nxt": 3, "down": None},
         3: {"kind": 3, "nxt": None, "down": None}}, 1, True))
    # A scan cycle that never returns to the root refuses
    # instead of looping.
    refuses(lambda: scan_list(
        {"root": {"next": "n1", "a": 0, "b": 0, "flag": 0},
         "n1": {"next": "n1", "a": 5, "b": 5, "flag": 0}}, "root"))


def test_colliding_qword_spellings_refuse_in_either_order():
    # 1 and 1 + 2**64 are the same qword id. A None-valued
    # entry under one spelling must not mask the collision:
    # refusal cannot depend on dict insertion order, and the
    # scan must not silently read the second spelling's node.
    def refuses(fn):
        try:
            fn()
        except ValueError:
            return
        raise AssertionError("expected ValueError for colliding ids")

    root = {"next": 1, "a": 0, "b": 0, "flag": 0}
    refuses(lambda: scan_list({1: None, 1 + (1 << 64): root}, 1))
    refuses(lambda: scan_list({1 + (1 << 64): root, 1: None}, 1))
    refuses(lambda: scan_list({1: None}, 1))
    assert scan_list({1: root}, 1) is None


def test_numeric_node_id_spellings_refuse():
    # Complex/Decimal/Fraction ids hash/compare equal to the
    # integer id they alias yet passed _token as opaque ids,
    # unlike bool/float/int-subclass spellings.
    from decimal import Decimal
    from fractions import Fraction
    def refuses(fn):
        try:
            fn()
        except ValueError:
            return
        raise AssertionError("expected ValueError for numeric id")
    nodes = {1: {"next": 2, "a": 0, "b": 0, "flag": 0},
             2: {"next": 1, "a": 5, "b": 5, "flag": 0}}
    for bad in (Decimal(1), Fraction(1), 1 + 0j, Decimal(0)):
        refuses(lambda bad=bad: scan_list(nodes, bad))
        refuses(lambda bad=bad: walk_chain(
            {1: {"kind": 4, "nxt": 3, "down": None},
             3: {"kind": 3, "nxt": None, "down": None}}, bad, "s"))
    assert scan_list(nodes, 1) == (5, 5)


def test_respelled_node_field_keys_refuse_and_unread_arms_stay_unread():
    class Resp(str):
        pass
    def respell(record, name):
        record[Resp(name)] = record.pop(name)
        return record
    def refused(fn, what):
        try:
            fn()
        except ValueError:
            pass
        else:
            raise AssertionError(what)
    def nodes():
        return {"root": {"next": "n1", "a": 0, "b": 0, "flag": 0},
                "n1": {"next": "root", "a": 5, "b": 9, "flag": 0}}
    for where, name in (("root", "next"), ("n1", "next"),
                        ("n1", "flag"), ("n1", "a"), ("n1", "b")):
        bad = nodes()
        respell(bad[where], name)
        refused(lambda bad=bad: scan_list(bad, "root"),
                "respelled scan %s.%s accepted" % (where, name))
    # The root's a/b/flag are never read, and a flagged node's
    # a/b stay unread.
    ok = nodes()
    respell(ok["root"], "flag")
    assert scan_list(ok, "root") == (9, 9)
    ok = nodes()
    ok["n1"]["flag"] = 1
    respell(ok["n1"], "a")
    assert scan_list(ok, "root") is None
    for name in ("kind", "nxt", "down"):
        bad = {"h": respell(
            {"kind": 4, "nxt": "k", "down": None}, name),
            "k": {"kind": 3, "nxt": None, "down": None}}
        refused(lambda bad=bad: walk_chain(bad, "h", "sentinel"),
                "respelled walk %s accepted" % name)


def test_walk_integer_zero_is_null():
    # 0x5d52498 / 0x5d524b6 / 0x5d524d0 test the pointers as qwords.
    for null in (None, 0, 1 << 64):
        # Kind > 2 with a null +0x10 pointer ends on the node itself.
        assert walk_chain({1: {"kind": 3, "nxt": null, "down": null}},
                          1, 9) == ("found", 1)
        # Kind <= 2 with a null +0x18 pointer backs up one step, both
        # at the outer loop head and inside the inner loop.
        nodes = {1: {"kind": 3, "nxt": 2, "down": null},
                 2: {"kind": 0, "nxt": null, "down": null}}
        assert walk_chain(nodes, 1, 9) == ("found", 1)
        nodes = {1: {"kind": 3, "nxt": 2, "down": null},
                 2: {"kind": 0, "nxt": null, "down": 3},
                 3: {"kind": 0, "nxt": null, "down": null}}
        assert walk_chain(nodes, 1, 9) == ("found", 1)
        try:
            walk_chain({}, null, 9)
        except OutOfRange:
            pass
        else:
            raise AssertionError("null head %r did not throw" % (null,))
    for bad in (False, 0.0):
        try:
            walk_chain({1: {"kind": 3, "nxt": bad, "down": None}}, 1, 9)
        except ValueError:
            pass
        else:
            raise AssertionError("accepted null spelling %r" % (bad,))


if __name__ == "__main__":
    tests = [v for k, v in sorted(globals().items())
             if k.startswith("test_")]
    for test in tests:
        test()
    print("%d tests passed" % len(tests))
