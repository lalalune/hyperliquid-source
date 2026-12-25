"""Model tests for node #115's recursive list-tree copy 0x5d4caa0."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from list_tree_copy_115 import CopyFailed, _destroy, copy_list, site_tails

CHECKS = []


def check(name, actual, expected):
    if actual != expected:
        raise AssertionError("%s: got %r, want %r" % (name, actual, expected))
    CHECKS.append(name)


def expect_raise(name, exception, fn):
    try:
        fn()
    except exception:
        CHECKS.append(name)
        return
    raise AssertionError("%s: expected %s" % (name, exception.__name__))


def sequential_alloc(start=0x1000, step=0x100, fail_after=None):
    state = {"count": 0, "order": []}

    def alloc():
        state["count"] += 1
        if fail_after is not None and state["count"] > fail_after:
            raise RuntimeError("out of memory")
        address = start + (state["count"] - 1) * step
        state["order"].append(address)
        return address

    return alloc, state


def worked_tree():
    # Head A with next B and child list C -> D (D having child E).
    return {
        0x1000: {"w0": 0xA1, "tail": bytes(range(16)),
                 "next": 0x2000, "child": 0x3000},
        0x2000: {"w0": 0xB2, "tail": bytes([0xFF] * 16),
                 "next": 0, "child": 0},
        0x3000: {"w0": 0xC3, "tail": bytes([1] * 16),
                 "next": 0x4000, "child": 0},
        0x4000: {"w0": 0xD4, "tail": bytes([2] * 16),
                 "next": 0, "child": 0x5000},
        0x5000: {"w0": 0xE5, "tail": bytes([3] * 16),
                 "next": 0, "child": 0},
    }


def native_width_exactness():
    # w0 is a dword, addresses/link qwords, tail 16 raw bytes:
    # bool must not alias 1 and a list is not the tail buffer;
    # bytearray tail copies identically.
    nodes = worked_tree()
    for fn in (lambda: copy_list(True, nodes, 0, lambda: 0x9000),
               lambda: copy_list(0x1000, nodes, True, lambda: 0x9000),
               lambda: site_tails({}, True)):
        expect_raise("bool address/link refused", ValueError, fn)
    for field, bad in (("w0", True), ("next", True), ("child", 1.0),
                       ("tail", list(range(16)))):
        broken = worked_tree()
        broken[0x1000][field] = bad
        expect_raise("bool/list %s refused" % field, ValueError,
                     lambda broken=broken: copy_list(
                         0x1000, broken, 0, sequential_alloc()[0]))
    alloc, _state = sequential_alloc()
    head_copy, copies = copy_list(0x1000, worked_tree(), 0, alloc)
    copies[head_copy]["next"] = True
    expect_raise("bool copy next refused", ValueError,
                 lambda: site_tails(copies, head_copy))
    byte_tail = worked_tree()
    byte_tail[0x1000]["tail"] = bytearray(range(16))
    alloc, _state = sequential_alloc()
    head_copy, copies = copy_list(0x1000, byte_tail, 0, alloc)
    check("bytearray tail copies as bytes",
          copies[head_copy]["tail"], bytes(range(16)))
    # Multi-byte-format memoryview tails measure in bytes: two
    # qwords are exactly the 16 raw bytes; sixteen dwords are 64.
    from array import array
    wide_tail = worked_tree()
    wide_tail[0x1000]["tail"] = memoryview(array("Q", [0, 0]))
    alloc, _state = sequential_alloc()
    head_copy, copies = copy_list(0x1000, wide_tail, 0, alloc)
    check("qword memoryview tail copies as 16 bytes",
          copies[head_copy]["tail"], bytes(16))
    long_tail = worked_tree()
    long_tail[0x1000]["tail"] = memoryview(array("I", range(16)))
    expect_raise("64-byte memoryview tail refused", ValueError,
                 lambda: copy_list(0x1000, long_tail, 0,
                                   sequential_alloc()[0]))


def dict_subclass_records_refused():
    # A dict subclass overriding __getitem__ can make repeated
    # reads of one field disagree: site_tails checks next != 0
    # and re-reads next to advance, so a flipping entry walks to
    # an address that was never the checked link. Node maps,
    # node entries and copy maps are exact dicts only.
    class Flip(dict):
        def __init__(self):
            super().__init__(next=0x2000, child=0)
            self.reads = 0

        def __getitem__(self, key):
            if key == "next":
                self.reads += 1
                return 0x2000 if self.reads % 2 else 0x3000
            return super().__getitem__(key)

    class Record(dict):
        pass

    copies = {0x1000: Flip(),
              0x2000: {"next": 0, "child": 0},
              0x3000: {"next": 0, "child": 0}}
    expect_raise("flipping copy entry refused", ValueError,
                 lambda: site_tails(copies, 0x1000))
    expect_raise("dict-subclass copies map refused", ValueError,
                 lambda: site_tails(Record(copies), 0x1000))
    nodes = worked_tree()
    expect_raise("dict-subclass nodes map refused", ValueError,
                 lambda: copy_list(0x1000, Record(nodes), 0,
                                   sequential_alloc()[0]))
    nodes[0x1000] = Record(nodes[0x1000])
    expect_raise("dict-subclass node entry refused", ValueError,
                 lambda: copy_list(0x1000, nodes, 0,
                                   sequential_alloc()[0]))


def exact_documented_key_sets():
    # Extra keys beside the documented source/copy entry shapes
    # refuse (the source entry before any allocation); nodes the
    # walk never visits stay unread.
    nodes = {0x1000: {"w0": 1, "tail": bytes(16), "next": 0,
                      "child": 0, "extra": 1}}
    alloc, state = sequential_alloc()
    expect_raise("source entry extra key refused", ValueError,
                 lambda: copy_list(0x1000, nodes, 0, alloc))
    check("no allocation before refusal", state["count"], 0)
    nodes = {0x1000: {"w0": 1, "tail": bytes(16), "next": 0,
                      "child": 0},
             0x9999: {"extra": 1}}
    alloc, _state = sequential_alloc()
    head_copy, copies = copy_list(0x1000, nodes, 0, alloc)
    check("unvisited node unread", site_tails(copies, head_copy),
          (head_copy, head_copy))
    copies[head_copy]["extra"] = 1
    expect_raise("copy entry extra key refused", ValueError,
                 lambda: site_tails(copies, head_copy))


def exact_address_keys():
    # A float/bool/int-subclass key hash-equals the qword
    # address, so subscripting spelled the source/copy node
    # at address 1 from an entry nobody stored under that
    # exact address. Unvisited entries stay unread.
    class Addr(int):
        pass

    entry = {"w0": 1, "tail": bytes(16), "next": 0, "child": 0}
    for bad_key in (1.0, True, Addr(1)):
        alloc, state = sequential_alloc()
        expect_raise("inexact source address key refused",
                     ValueError,
                     lambda bad_key=bad_key: copy_list(
                         1, {bad_key: entry}, 0, alloc))
        check("no allocation for inexact address",
              state["count"], 0)
        expect_raise("inexact copy address key refused",
                     ValueError,
                     lambda bad_key=bad_key: site_tails(
                         {bad_key: {"next": 0, "child": 0}}, 1))
    alloc, _state = sequential_alloc()
    head_copy, copies = copy_list(
        0x1000, {0x1000: entry, 1.0: {"extra": 1}}, 0, alloc)
    check("unvisited inexact-key node unread",
          site_tails(copies, head_copy), (head_copy, head_copy))


def site_tails_exact_copy_records():
    # A visited copy entry is the full record copy_list produces:
    # a {next, child}-only entry, a bool w0/prev or a short/list
    # tail was silently walked as a copy nobody stored, and a
    # next/child cycle looped forever instead of refusing like a
    # source cycle.
    def full(**kw):
        entry = {"w0": 1, "tail": bytes(16), "prev": 0,
                 "next": 0, "child": 0}
        entry.update(kw)
        return entry

    for name, copies in (
            ("missing copy fields", {0x1000: {"next": 0, "child": 0}}),
            ("bool copy w0", {0x1000: full(w0=True)}),
            ("bool copy prev", {0x1000: full(prev=True)}),
            ("short copy tail", {0x1000: full(tail=b"short")}),
            ("list copy tail", {0x1000: full(tail=list(range(16)))}),
            ("next cycle", {0x1000: full(next=0x1000)}),
            ("child cycle", {0x1000: full(child=0x1000)}),
            ("next two-cycle", {0x1000: full(next=0x2000),
                                0x2000: full(next=0x1000)})):
        expect_raise(name + " refused", ValueError,
                     lambda copies=copies: site_tails(copies, 0x1000))
    check("valid site tails unchanged",
          site_tails({0x1000: full(next=0x2000, child=0x3000),
                      0x2000: full(), 0x3000: full()}, 0x1000),
          (0x2000, 0x3000))


def main():
    site_tails_exact_copy_records()
    native_width_exactness()
    exact_address_keys()
    exact_documented_key_sets()
    dict_subclass_records_refused()
    expect_raise("null head raises",
                 ValueError, lambda: copy_list(0, {}, 0, lambda: 0x1000))
    # Single node: fields copied, links set, gap bytes absent.
    alloc, _ = sequential_alloc()
    head, copies = copy_list(
        0x1000,
        {0x1000: {"w0": 0x12345678, "tail": b"0123456789abcdef",
                  "next": 0, "child": 0}},
        0xDEAD, alloc)
    check("single head", head, 0x1000)
    check("single entry",
          copies[0x1000],
          {"w0": 0x12345678, "tail": b"0123456789abcdef",
           "prev": 0xDEAD, "next": 0, "child": 0})
    # Worked tree: structure, links, and allocation order.
    nodes = worked_tree()
    snapshot = {k: dict(v) for k, v in nodes.items()}
    alloc, state = sequential_alloc()
    head, copies = copy_list(0x1000, nodes, 0xBEEF, alloc)
    check("worked head", head, 0x1000)
    check("allocation order", state["order"],
          [0x1000, 0x1100, 0x1200, 0x1300, 0x1400])
    # Copy addresses follow allocation order: A, C, D, E, B.
    a, c, d, e, b = 0x1000, 0x1100, 0x1200, 0x1300, 0x1400
    check("head links", (copies[a]["prev"], copies[a]["next"],
                         copies[a]["child"]), (0xBEEF, b, c))
    check("sibling prev", copies[b]["prev"], a)
    check("child prev", copies[c]["prev"], a)
    check("child sibling prev", copies[d]["prev"], c)
    check("grandchild prev", copies[e]["prev"], d)
    check("grandchild chain", copies[d]["child"], e)
    check("w0 copied", (copies[a]["w0"], copies[b]["w0"],
                        copies[c]["w0"], copies[d]["w0"], copies[e]["w0"]),
          (0xA1, 0xB2, 0xC3, 0xD4, 0xE5))
    check("tail copied", copies[a]["tail"], bytes(range(16)))
    check("source untouched", nodes, snapshot)
    check("site tails", site_tails(copies, head), (b, c))
    check("site tails single", site_tails(
        {0x1000: {"w0": 1, "tail": bytes(16), "prev": 0,
                  "next": 0, "child": 0}}, 0x1000), (0x1000, 0x1000))
    # Ten-deep child nesting: innermost copy links back up.
    deep = {}
    base = 0x1000
    for i in range(10):
        deep[base + i * 0x100] = {
            "w0": i, "tail": bytes([i] * 16), "next": 0,
            "child": base + (i + 1) * 0x100 if i < 9 else 0}
    alloc, _ = sequential_alloc()
    head, copies = copy_list(base, deep, 0, alloc)
    check("deep head child", copies[head]["child"], head + 0x100)
    check("deep deepest prev",
          copies[head + 9 * 0x100]["prev"], head + 8 * 0x100)
    # Structural guards.
    expect_raise("missing node", ValueError,
                 lambda: copy_list(0x1000, {}, 0, lambda: 0x1000))
    expect_raise("missing field", ValueError,
                 lambda: copy_list(
                     0x1000, {0x1000: {"w0": 1, "tail": bytes(16),
                                      "next": 0}}, 0, lambda: 0x1000))
    expect_raise("bad tail length", ValueError,
                 lambda: copy_list(
                     0x1000, {0x1000: {"w0": 1, "tail": b"short",
                                      "next": 0, "child": 0}},
                     0, lambda: 0x1000))

    class EvilBytes(bytes):
        def __bytes__(self):
            return b"Z" * 16

    expect_raise("bytes subclass tail refused", ValueError,
                 lambda: copy_list(
                     0x1000, {0x1000: {"w0": 1, "tail": EvilBytes(b"A" * 16),
                                      "next": 0, "child": 0}},
                     0, lambda: 0x1000))
    expect_raise("strided memoryview tail refused", ValueError,
                 lambda: copy_list(
                     0x1000, {0x1000: {"w0": 1,
                                      "tail": memoryview(bytes(range(32)))[::2],
                                      "next": 0, "child": 0}},
                     0, lambda: 0x1000))
    expect_raise("multi-dimensional memoryview tail refused", ValueError,
                 lambda: copy_list(
                     0x1000, {0x1000: {"w0": 1,
                                      "tail": memoryview(
                                          bytes(range(16))).cast(
                                              "B", [4, 4]),
                                      "next": 0, "child": 0}},
                     0, lambda: 0x1000))
    alloc, _ = sequential_alloc()
    head_mv, copies_mv = copy_list(
        0x1000, {0x1000: {"w0": 1, "tail": memoryview(b"0123456789abcdef"),
                          "next": 0, "child": 0}},
        0, alloc)
    check("contiguous memoryview tail copied",
          copies_mv[head_mv]["tail"], b"0123456789abcdef")
    expect_raise("sibling cycle", ValueError,
                 lambda: copy_list(
                     0x1000,
                     {0x1000: {"w0": 1, "tail": bytes(16),
                               "next": 0x2000, "child": 0},
                      0x2000: {"w0": 2, "tail": bytes(16),
                               "next": 0x1000, "child": 0}},
                     0, sequential_alloc()[0]))
    expect_raise("child cycle", ValueError,
                 lambda: copy_list(
                     0x1000,
                     {0x1000: {"w0": 1, "tail": bytes(16),
                               "next": 0, "child": 0x2000},
                      0x2000: {"w0": 2, "tail": bytes(16),
                               "next": 0, "child": 0x1000}},
                     0, sequential_alloc()[0]))
    # Allocation failure inside a child list: the inner head copy
    # is torn down first, then the outer head copy.
    nodes = {
        0x1000: {"w0": 1, "tail": bytes(16), "next": 0, "child": 0x3000},
        0x3000: {"w0": 3, "tail": bytes(16), "next": 0x4000, "child": 0},
        0x4000: {"w0": 4, "tail": bytes(16), "next": 0, "child": 0},
    }
    alloc, _ = sequential_alloc(fail_after=2)
    try:
        copy_list(0x1000, nodes, 0, alloc)
        raise AssertionError("child-list failure: expected CopyFailed")
    except CopyFailed as exc:
        check("child-list failure deletes", exc.deletes,
              [(0x1100, 0x30), (0x1000, 0x30)])
    # Allocation failure on a sibling: only the head copy is torn down.
    nodes = {
        0x1000: {"w0": 1, "tail": bytes(16), "next": 0x2000, "child": 0},
        0x2000: {"w0": 2, "tail": bytes(16), "next": 0, "child": 0},
    }
    alloc, _ = sequential_alloc(fail_after=1)
    try:
        copy_list(0x1000, nodes, 0, alloc)
        raise AssertionError("sibling failure: expected CopyFailed")
    except CopyFailed as exc:
        check("sibling failure deletes", exc.deletes, [(0x1000, 0x30)])
    # Failure on the very first allocation: no head copy exists.
    alloc, _ = sequential_alloc(fail_after=0)
    try:
        copy_list(0x1000, nodes, 0, alloc)
        raise AssertionError("first failure: expected CopyFailed")
    except CopyFailed as exc:
        check("first failure deletes", exc.deletes, [])
    # A zero or repeated allocation address is not a fresh node:
    # storing it would overwrite the earlier copy (a zero head
    # copy reads as no copy), silently losing a node.
    pair = {
        0x1000: {"w0": 1, "tail": bytes(16), "next": 0x2000,
                 "child": 0},
        0x2000: {"w0": 2, "tail": bytes(16), "next": 0, "child": 0},
    }
    expect_raise("duplicate alloc address refused", ValueError,
                 lambda: copy_list(0x1000, pair, 0, lambda: 0x9000))
    expect_raise("null alloc address refused", ValueError,
                 lambda: copy_list(0x1000, pair, 0, lambda: 0))
    # Cleanup teardown of a deep child chain deletes
    # deepest-first iteratively instead of raising
    # RecursionError over the CopyFailed it serves.
    deep_copies = {
        address: {"child": address + 1 if address < 5000 else 0,
                  "next": 0}
        for address in range(1, 5001)
    }
    deep_deletes = []
    _destroy(deep_copies, 1, deep_deletes)
    check("deep cleanup teardown deepest-first", deep_deletes,
          [(address, 0x30) for address in range(5000, 0, -1)])
    # A deep child chain copies iteratively instead of raising
    # RecursionError: the copy walk itself, not only the cleanup
    # teardown above, must survive nesting past the interpreter
    # recursion limit, and an allocation failure at the bottom
    # must still surface as CopyFailed with innermost-first
    # teardown deletes.
    depth = 2000
    deep_nodes = {
        address: {"w0": address, "tail": bytes(16), "next": 0,
                  "child": address + 1 if address < depth else 0}
        for address in range(1, depth + 1)
    }
    alloc, _ = sequential_alloc()
    deep_head, deep_copies = copy_list(1, deep_nodes, 0, alloc)
    check("deep child chain copied", len(deep_copies), depth)
    node = deep_head
    for _ in range(depth - 1):
        node = deep_copies[node]["child"]
    check("deep child chain deepest w0", deep_copies[node]["w0"], depth)
    alloc, _ = sequential_alloc(fail_after=depth - 1)
    try:
        copy_list(1, deep_nodes, 0, alloc)
        raise AssertionError("deep failure: expected CopyFailed")
    except CopyFailed as exc:
        check("deep failure deletes innermost-first", exc.deletes,
              [(0x1000 + i * 0x100, 0x30)
               for i in range(depth - 2, -1, -1)])
    # Allocator raising BaseException is not an allocation
    # failure: it must not be converted into CopyFailed (which
    # would swallow KeyboardInterrupt/SystemExit); the pad
    # destroys the copies built so far and re-raises by identity.
    for error in (KeyboardInterrupt(), SystemExit(3)):
        calls = {"count": 0}
        def alloc(calls=calls, error=error):
            calls["count"] += 1
            if calls["count"] > 1:
                raise error
            return 0x9000
        try:
            copy_list(0x1000, worked_tree(), 0, alloc)
        except BaseException as exc:
            check("alloc BaseException identity", exc is error, True)
        else:
            raise AssertionError("alloc BaseException swallowed")
    print("%d checks passed" % len(CHECKS))


if __name__ == "__main__":
    main()
