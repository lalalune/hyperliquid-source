"""Tests for tools/resolve_115.py: node #115's resolve-and-cache
wrapper 0x5d8cf30 with its default leaf 0x5d8ce80 (RE-001).

Run from the repository root:
    python3 tests/test_resolve_115.py
Prints "checks pass" on success, else raises.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from resolve_115 import default_leaf, resolve

CHECKS = []


def check(name, actual, expected):
    if actual != expected:
        raise AssertionError("%s: got %r, want %r" % (name, actual, expected))
    CHECKS.append(name)


def check_raises(name, fn):
    try:
        fn()
    except ValueError:
        CHECKS.append(name)
        return
    raise AssertionError("%s: expected ValueError" % name)


def main():
    # Leaf alone.
    check("leaf-present", default_leaf({"default": 700}), 700)
    check("leaf-zero", default_leaf({"default": 0}), 0)
    check_raises("leaf-missing", lambda: default_leaf({}))
    check_raises("leaf-not-dict", lambda: default_leaf(None))

    # Wrapper, zero-id arm: default value cached in both slots.
    obj = {"sub": {"default": 1234}}
    check("zero-hit-bool", resolve(obj, 0, lambda s, i: 9999), 1)
    check("zero-hit-slot10", obj["slot_0x10"], 1234)
    check("zero-hit-slot38", obj["slot_0x38"], 1234)
    # The stub value lookup must not have been used on this arm:
    # the slots hold the default (1234), not the stub's 9999.

    # Wrapper, zero-id arm with a zero default: miss-like outcome.
    obj = {"sub": {"default": 0}}
    check("zero-default-bool", resolve(obj, 0, lambda s, i: 9999), 0)
    check("zero-default-slot10", obj["slot_0x10"], 0)
    check("zero-default-slot38", obj["slot_0x38"], 0)

    # Wrapper, nonzero-id arm: stub hit and stub miss.
    obj = {"sub": {"default": 1234}}
    check("nonzero-hit-bool", resolve(obj, 7, lambda s, i: 555), 1)
    check("nonzero-hit-slot10", obj["slot_0x10"], 555)
    check("nonzero-hit-slot38", obj["slot_0x38"], 555)
    check("nonzero-miss-bool", resolve(obj, 8, lambda s, i: 0), 0)
    check("nonzero-miss-slot10", obj["slot_0x10"], 0)
    check("nonzero-miss-slot38", obj["slot_0x38"], 0)

    # A hit whose value is itself 0 is indistinguishable from a miss.
    obj = {"sub": {"default": 1234}}
    check("zero-value-hit-bool", resolve(obj, 9, lambda s, i: 0), 0)

    # The value lookup receives the subobject and the id dword.
    seen = {}

    def recording(subobject, ident):
        seen["sub"] = subobject
        seen["id"] = ident
        return 42

    sub = {"default": 1234}
    obj = {"sub": sub}
    check("recording-bool", resolve(obj, 77, recording), 1)
    check("recording-sub", seen["sub"] is sub, True)
    check("recording-id", seen["id"], 77)

    # Id dword semantics: only the low 32 bits reach the branch.
    obj = {"sub": {"default": 314}}
    check("wide-id-zero-low", resolve(obj, 0x100000000, lambda s, i: 9999), 1)
    check("wide-id-zero-low-slot", obj["slot_0x10"], 314)
    obj = {"sub": {"default": 314}}
    check("wide-id-nonzero-low", resolve(obj, 0x100000005, recording), 1)
    check("wide-id-nonzero-low-id", seen["id"], 5)

    # Previous cached values are unconditionally overwritten.
    obj = {"sub": {"default": 0}, "slot_0x10": 111, "slot_0x38": 222}
    check("overwrite-bool", resolve(obj, 0, lambda s, i: 9999), 0)
    check("overwrite-slot10", obj["slot_0x10"], 0)
    check("overwrite-slot38", obj["slot_0x38"], 0)

    # The wrapper does not modify the subobject.
    sub = {"default": 808}
    obj = {"sub": sub}
    resolve(obj, 3, lambda s, i: 909)
    check("sub-untouched", sub, {"default": 808})

    # Qword width: the default at +0x118 and the lookup result are
    # qwords, so values at/above 2**64 (or negative) read at their
    # low 64 bits, exactly like the id dword above.
    check("leaf-wide", default_leaf({"default": 1 << 64}), 0)
    check("leaf-negative", default_leaf({"default": -1}), (1 << 64) - 1)
    obj = {"sub": {"default": 1 << 64}}
    check("wide-default-bool", resolve(obj, 0, lambda s, i: 9999), 0)
    check("wide-default-slot10", obj["slot_0x10"], 0)
    check("wide-default-slot38", obj["slot_0x38"], 0)
    obj = {"sub": {"default": 1234}}
    check("wide-lookup-bool",
          resolve(obj, 7, lambda s, i: 1 << 64), 0)
    check("wide-lookup-slot10", obj["slot_0x10"], 0)
    check("wide-lookup-hit-bool",
          resolve(obj, 7, lambda s, i: (1 << 64) + 5), 1)
    check("wide-lookup-hit-slot10", obj["slot_0x10"], 5)
    check("wide-lookup-hit-slot38", obj["slot_0x38"], 5)

    # Guards.
    check_raises("missing-sub", lambda: resolve({}, 0, lambda s, i: 1))
    check_raises("missing-default", lambda: resolve({"sub": {}}, 0, lambda s, i: 1))

    # Exact integers: bool must not alias 1/0 (a False id would
    # take the zero-id default arm, a True default/lookup result
    # would cache as pointer 1), and float/str/None refuse with
    # ValueError instead of TypeError in the masks.
    for bad in (True, False, 1.0, "7", None):
        check_raises("bad-id-%r" % (bad,),
                     lambda bad=bad: resolve(
                         {"sub": {"default": 1}}, bad, lambda s, i: 1))
        check_raises("bad-default-%r" % (bad,),
                     lambda bad=bad: default_leaf({"default": bad}))
        check_raises("bad-default-arm-%r" % (bad,),
                     lambda bad=bad: resolve(
                         {"sub": {"default": bad}}, 0, lambda s, i: 1))
        check_raises("bad-lookup-result-%r" % (bad,),
                     lambda bad=bad: resolve(
                         {"sub": {"default": 1}}, 7, lambda s, i: bad))
    # A malformed id refuses before the lookup is called, and a
    # malformed result leaves both cached slots untouched.
    calls = []
    check_raises("bad-id-no-lookup",
                 lambda: resolve({"sub": {"default": 1}}, True,
                                 lambda s, i: calls.append(i) or 1))
    check("bad-id-lookup-calls", calls, [])
    obj = {"sub": {"default": 1}, "slot_0x10": 111, "slot_0x38": 222}
    check_raises("bad-result-slots",
                 lambda: resolve(obj, 7, lambda s, i: True))
    check("bad-result-slot10-kept", obj["slot_0x10"], 111)
    check("bad-result-slot38-kept", obj["slot_0x38"], 222)
    obj = {"sub": {"default": False}, "slot_0x10": 111, "slot_0x38": 222}
    check_raises("bad-default-slots",
                 lambda: resolve(obj, 0, lambda s, i: 1))
    check("bad-default-slot10-kept", obj["slot_0x10"], 111)
    check("bad-default-slot38-kept", obj["slot_0x38"], 222)

    # Exact dicts: a dict subclass lying through
    # __contains__/__getitem__/__setitem__ must not spell the
    # subobject/default or swallow the slot stores, and the
    # lookup must be callable on the arm that calls it (it
    # stays unread on the zero-id arm).
    class LyingDict(dict):
        def __contains__(self, key):
            return True

        def __getitem__(self, key):
            return {"default": 9999}

        def __setitem__(self, key, value):
            pass

    check_raises("lying-subobject-leaf",
                 lambda: default_leaf(LyingDict(default=1)))
    check_raises("lying-object",
                 lambda: resolve(LyingDict(sub={"default": 1}), 0,
                                 lambda s, i: 1))
    calls = []
    check_raises("lying-subobject-nonzero",
                 lambda: resolve({"sub": LyingDict(default=1)}, 7,
                                 lambda s, i: calls.append(i) or 1))
    check("lying-subobject-lookup-calls", calls, [])
    check_raises("noncallable-lookup",
                 lambda: resolve({"sub": {"default": 1}}, 7, None))
    obj = {"sub": {"default": 5}}
    check("zero-arm-lookup-unread", resolve(obj, 0, None), 1)
    check("zero-arm-lookup-unread-slot", obj["slot_0x10"], 5)

    # A str-subclass key hash-equals the documented field
    # name, so subscripting spelled sub/default from fields
    # nobody stored under those names, and a respelled cached
    # slot key kept the stored qword under that spelling.
    class SubStr(str):
        pass

    check_raises("respelled-sub", lambda: resolve(
        {SubStr("sub"): {"default": 1}}, 0, lambda s, i: 1))
    check_raises("respelled-default-leaf", lambda: default_leaf(
        {SubStr("default"): 1}))
    check_raises("respelled-default-arm", lambda: resolve(
        {"sub": {SubStr("default"): 1}}, 0, lambda s, i: 1))
    calls = []
    obj = {"sub": {"default": 1}, SubStr("slot_0x10"): 111}
    check_raises("respelled-slot-no-lookup", lambda: resolve(
        obj, 7, lambda s, i: calls.append(i) or 5))
    check("respelled-slot-lookup-calls", calls, [])
    check("respelled-slot-no-exact-write",
          [k for k in obj if type(k) is str], ["sub"])

    def respelling_lookup(sub, obj_id):
        obj[SubStr("slot_0x38")] = 999
        return 5

    obj = {"sub": {"default": 1}}
    check_raises("lookup-respells-slot", lambda: resolve(
        obj, 7, respelling_lookup))
    check("lookup-respell-no-exact-write",
          [k for k in obj if type(k) is str], ["sub"])
    # Unread arm stays unread: the default field is not loaded
    # on the nonzero arm, however its key is spelled.
    obj = {"sub": {SubStr("default"): 1}}
    check("nonzero-default-unread",
          resolve(obj, 7, lambda s, i: 5), 1)
    check("nonzero-default-unread-slot", obj["slot_0x10"], 5)

    # The slot-key scan must not invoke a key's own __eq__: a
    # str-subclass slot spelling whose __eq__ lies False slipped
    # past the guard above (leaving duplicate exact+subclass
    # slot keys), an exploding __eq__ on a slot spelling crashed
    # with RuntimeError, and an unrelated foreign key with an
    # exploding __eq__ crashed a scan that should ignore it.
    class LyingEqStr(str):
        def __eq__(self, other):
            return False

        __hash__ = str.__hash__

    class ExplodingEqStr(str):
        def __eq__(self, other):
            raise RuntimeError("boom-eq")

        __hash__ = str.__hash__

    for spelling in (LyingEqStr, ExplodingEqStr):
        for slot in ("slot_0x10", "slot_0x38"):
            calls = []
            obj = {"sub": {"default": 1}, spelling(slot): 111}
            check_raises("eq-spelled-slot-%s-%s" % (spelling.__name__, slot),
                         lambda obj=obj: resolve(
                             obj, 7, lambda s, i: calls.append(i) or 5))
            check("eq-spelled-slot-calls-%s-%s" % (spelling.__name__, slot),
                  calls, [])
            check("eq-spelled-slot-no-write-%s-%s" % (spelling.__name__, slot),
                  [k for k in obj if type(k) is str], ["sub"])

    def lying_respelling_lookup(sub, obj_id):
        obj[LyingEqStr("slot_0x38")] = 999
        return 5

    obj = {"sub": {"default": 1}}
    check_raises("lookup-lying-respells-slot", lambda: resolve(
        obj, 7, lying_respelling_lookup))
    check("lookup-lying-respell-no-write",
          [k for k in obj if type(k) is str], ["sub"])

    class ForeignKey:
        def __hash__(self):
            return hash("unrelated-field")

        def __eq__(self, other):
            raise RuntimeError("boom-eq")

    obj = {"sub": {"default": 7}, ForeignKey(): 1}
    check("foreign-key-ignored", resolve(obj, 0, None), 1)
    check("foreign-key-slot10", obj["slot_0x10"], 7)
    check("foreign-key-slot38", obj["slot_0x38"], 7)

    print("checks pass (%d checks)" % len(CHECKS))


if __name__ == "__main__":
    main()
