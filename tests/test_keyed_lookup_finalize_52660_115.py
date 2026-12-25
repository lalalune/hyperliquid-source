"""Tests for the node #115 keyed lookup finalize model
(wrapper 0x606c680 + lookup 0x5d52660).

Target-grounded expectations: the wrapper's null-key path,
the lookup's null-out early return, the auxiliary call
before the walk, the lower-bound walk, the value1 <=
field < value2 acceptance range with its boundaries, the
success write and call order, and the input guards. Run
from the repository root:

    python3 tests/test_keyed_lookup_finalize_52660_115.py
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from keyed_lookup_finalize_52660_115 import (
    AUX_CALLEE, AUX_OFFSET, AUX_RELEASE_CALLEE, FLAG_OFFSET,
    KEY_OFFSET, LOOKUP, LOOKUP_FDE, NODE_KEY_OFFSET,
    NODE_LEFT_OFFSET, NODE_RIGHT_OFFSET, OUT1_OFFSET,
    OUT2_OFFSET, PAYLOAD_CALLEE, PAYLOAD_OFFSET,
    SLOT_REPLACE_CALL, TAIL_HELPER, TAIL_JUMP_CALLER_FDE,
    TAIL_JUMP_SITE, TREE_HEADER_OFFSET, TREE_ROOT_OFFSET,
    WRAPPER, WRAPPER_FDE, Key, Node, RecordingHooks,
    TreeNode, finalize_6c680, lookup_52660)

CHECKS = []


def check(name, condition):
    if not condition:
        raise AssertionError("failed: %s" % name)
    CHECKS.append(name)


def test_constants():
    check("wrapper address", WRAPPER == 0x606C680)
    check("lookup address", LOOKUP == 0x5D52660)
    check("wrapper FDE", WRAPPER_FDE == (0x606C680, 0x606C6A5))
    check("lookup FDE", LOOKUP_FDE == (0x5D52660, 0x5D52765))
    check("key offset", KEY_OFFSET == 0x68)
    check("out1 offset", OUT1_OFFSET == 0x08)
    check("out2 offset", OUT2_OFFSET == 0x20)
    check("flag offset", FLAG_OFFSET == 0x60)
    check("tree header offset", TREE_HEADER_OFFSET == 0xCA8)
    check("tree root offset", TREE_ROOT_OFFSET == 0xCB0)
    check("aux offset", AUX_OFFSET == 0x988)
    check("node left offset", NODE_LEFT_OFFSET == 0x10)
    check("node right offset", NODE_RIGHT_OFFSET == 0x18)
    check("node key offset", NODE_KEY_OFFSET == 0x20)
    check("payload offset", PAYLOAD_OFFSET == 0x28)
    check("aux callee", AUX_CALLEE == 0x606CA40)
    check("aux release callee", AUX_RELEASE_CALLEE == 0x60D52F0)
    check("payload callee", PAYLOAD_CALLEE == 0x5D4E140)
    check("slot replace call site", SLOT_REPLACE_CALL == 0x5D4CD33)
    check("tail jump site", TAIL_JUMP_SITE == 0x606C6D6)
    check("tail jump caller FDE",
          TAIL_JUMP_CALLER_FDE == (0x606C6B0, 0x606C6DB))
    check("tail helper", TAIL_HELPER == 0x606C190)


def test_wrapper_null_node_raises():
    try:
        finalize_6c680(None, 1, 2, RecordingHooks())
    except ValueError:
        check("null node raises", True)
    else:
        check("null node raises", False)


def test_wrapper_null_key_stores_zero_and_calls_nothing():
    hooks = RecordingHooks()
    node = Node(None)
    result = finalize_6c680(node, 10, 20, hooks)
    check("null key returns 0", result == 0)
    check("null key stores 0 at +0x60", node.fields[FLAG_OFFSET] == 0)
    check("null key calls nothing", hooks.events == [])


def test_lookup_null_key_raises():
    try:
        lookup_52660(None, 1, 2, Node(), RecordingHooks())
    except ValueError:
        check("null key raises", True)
    else:
        check("null key raises", False)


def test_lookup_null_out_returns_zero_without_calls():
    key = Key(TreeNode(10))
    node = Node(key)
    for out1, out2 in ((False, True), (True, False), (False, False)):
        hooks = RecordingHooks()
        result = lookup_52660(key, 5, 20, node, hooks,
                              out1_present=out1, out2_present=out2)
        check("null out returns 0", result == 0)
        check("null out calls nothing", hooks.events == [])
        check("null out writes nothing", OUT1_OFFSET not in node.fields)


def tree_10_20_30():
    return Key(TreeNode(20, TreeNode(10), TreeNode(30)))


def test_empty_tree_returns_zero_after_aux_and_release():
    hooks = RecordingHooks()
    node = Node(Key(None))
    result = lookup_52660(node.key, 5, 20, node, hooks)
    check("empty tree returns 0", result == 0)
    check("empty tree call order",
          hooks.events == [("aux_lookup", node.key, 5, 20, node,
                            OUT1_OFFSET, node, OUT2_OFFSET),
                           ("aux_release", node.key)])
    check("empty tree writes nothing", OUT1_OFFSET not in node.fields)


def test_no_candidate_returns_zero():
    hooks = RecordingHooks()
    node = Node(tree_10_20_30())
    result = lookup_52660(node.key, 31, 100, node, hooks)
    check("no candidate returns 0", result == 0)
    check("no candidate releases", hooks.events[-1] == ("aux_release",
                                                        node.key))
    check("no candidate writes nothing", OUT1_OFFSET not in node.fields)


def test_candidate_at_upper_bound_returns_zero():
    hooks = RecordingHooks()
    node = Node(tree_10_20_30())
    result = lookup_52660(node.key, 15, 20, node, hooks)
    check("candidate equal to value2 returns 0", result == 0)
    check("bound equality writes nothing", OUT1_OFFSET not in node.fields)


def test_range_match_writes_and_orders_calls():
    hooks = RecordingHooks()
    node = Node(tree_10_20_30())
    result = lookup_52660(node.key, 15, 25, node, hooks)
    check("range match returns 1", result == 1)
    check("range match writes matched field",
          node.fields[OUT1_OFFSET] == 20)
    candidate = node.key.root
    check("range match call order",
          hooks.events == [("aux_lookup", node.key, 15, 25, node,
                            OUT1_OFFSET, node, OUT2_OFFSET),
                           ("payload", node, OUT2_OFFSET, candidate,
                            PAYLOAD_OFFSET),
                           ("aux_release", node.key)])


def test_lower_bound_picks_smallest_not_below():
    node = Node(tree_10_20_30())
    hooks = RecordingHooks()
    lookup_52660(node.key, 10, 11, node, hooks)
    check("exact value1 matches itself", node.fields[OUT1_OFFSET] == 10)
    node = Node(tree_10_20_30())
    hooks = RecordingHooks()
    lookup_52660(node.key, 21, 100, node, hooks)
    check("value1 between keys picks the next key",
          node.fields[OUT1_OFFSET] == 30)


def test_walk_goes_right_below_and_left_above():
    root = TreeNode(50, TreeNode(30, TreeNode(20), TreeNode(40)),
                    TreeNode(70, TreeNode(60), TreeNode(80)))
    node = Node(Key(root))
    hooks = RecordingHooks()
    lookup_52660(node.key, 55, 100, node, hooks)
    check("walk right then left finds 60", node.fields[OUT1_OFFSET] == 60)
    node = Node(Key(root))
    hooks = RecordingHooks()
    lookup_52660(node.key, 5, 100, node, hooks)
    check("walk left to the smallest finds 20",
          node.fields[OUT1_OFFSET] == 20)


def test_wrapper_stores_lookup_result():
    hooks = RecordingHooks()
    node = Node(tree_10_20_30())
    result = finalize_6c680(node, 15, 25, hooks)
    check("wrapper returns 1 on match", result == 1)
    check("wrapper stores 1 at +0x60", node.fields[FLAG_OFFSET] == 1)
    check("wrapper match also writes +0x08",
          node.fields[OUT1_OFFSET] == 20)
    hooks = RecordingHooks()
    node = Node(tree_10_20_30())
    result = finalize_6c680(node, 15, 20, hooks)
    check("wrapper returns 0 on range failure", result == 0)
    check("wrapper stores 0 at +0x60", node.fields[FLAG_OFFSET] == 0)


def test_unsigned_max_boundaries():
    top = 2 ** 64 - 1
    node = Node(Key(TreeNode(top - 1)))
    hooks = RecordingHooks()
    result = lookup_52660(node.key, 5, top, node, hooks)
    check("max-1 field below max bound matches", result == 1)
    check("max-1 field written",
          node.fields[OUT1_OFFSET] == top - 1)
    node = Node(Key(TreeNode(top)))
    hooks = RecordingHooks()
    result = lookup_52660(node.key, top, top, node, hooks)
    check("max field equal to max bound fails", result == 0)


def test_comparisons_at_qword_width():
    wrap = 2 ** 64
    node = Node(tree_10_20_30())
    hooks = RecordingHooks()
    result = lookup_52660(node.key, wrap + 15, wrap + 25, node, hooks)
    check("value registers wrap at qword width", result == 1)
    check("wrapped values still match 20",
          node.fields[OUT1_OFFSET] == 20)
    node = Node(Key(TreeNode(wrap + 20)))
    hooks = RecordingHooks()
    result = lookup_52660(node.key, 15, 25, node, hooks)
    check("field wraps at qword width", result == 1)
    check("wrapped field written as its qword",
          node.fields[OUT1_OFFSET] == 20)
    node = Node(tree_10_20_30())
    hooks = RecordingHooks()
    result = lookup_52660(node.key, -1, 25, node, hooks)
    check("value1 -1 is the unsigned maximum", result == 0)
    check("unsigned-max value1 writes nothing",
          OUT1_OFFSET not in node.fields)


def test_native_width_exactness():
    # value registers and node keys are qwords: bool/float must
    # not alias 1, and refusal happens before the aux call.
    for value1, value2 in ((True, 25), (15, True), (15.0, 25)):
        node = Node(tree_10_20_30())
        hooks = RecordingHooks()
        try:
            lookup_52660(node.key, value1, value2, node, hooks)
        except ValueError:
            check("bool/float value refused", hooks.events == [])
        else:
            check("bool/float value refused", False)
    node = Node(Key(TreeNode(True)))
    hooks = RecordingHooks()
    try:
        lookup_52660(node.key, 0, 25, node, hooks)
    except ValueError:
        check("bool node key refused", OUT1_OFFSET not in node.fields)
    else:
        check("bool node key refused", False)
    # Null-out arm returns before the value registers are read.
    node = Node(tree_10_20_30())
    hooks = RecordingHooks()
    result = lookup_52660(node.key, True, True, node, hooks,
                          out1_present=False)
    check("null out leaves values unread", result == 0
          and hooks.events == [])


def test_payload_exception_still_releases():
    class BoomHooks(RecordingHooks):
        def payload(self, node, candidate):
            self.events.append(("payload", node, OUT2_OFFSET, candidate,
                                PAYLOAD_OFFSET))
            raise RuntimeError("payload failed")

    node = Node(Key(TreeNode(10)))
    hooks = BoomHooks()
    try:
        lookup_52660(node.key, 5, 20, node, hooks)
    except RuntimeError:
        pass
    else:
        check("payload exception propagates", False)
    check("payload exception still releases",
          [event[0] for event in hooks.events]
          == ["aux_lookup", "payload", "aux_release"]
          and node.fields[OUT1_OFFSET] == 10)


def test_null_qword_key_spelling():
    # The +0x68 key slot is a qword pointer, so a plain integer
    # null spelling (0, or 2**64 wrapping to it) stores 0 and
    # calls nothing, exactly like None; the lookup raises.
    for null_key in (0, 2 ** 64):
        hooks = RecordingHooks()
        node = Node(null_key)
        result = finalize_6c680(node, 10, 20, hooks)
        check("null qword key returns 0: %r" % null_key,
              result == 0)
        check("null qword key stores 0: %r" % null_key,
              node.fields[FLAG_OFFSET] == 0)
        check("null qword key calls nothing: %r" % null_key,
              hooks.events == [])
        try:
            lookup_52660(null_key, 10, 20, node, hooks)
        except ValueError:
            check("null qword lookup raises: %r" % null_key,
                  hooks.events == [])
        else:
            check("null qword lookup raises: %r" % null_key, False)


def test_output_gate_precedes_key_and_tree_walk():
    for absent in ((False, True), (True, False), (False, False)):
        for key in (None, 0, 1 << 64):
            hooks = RecordingHooks()
            node = Node(key)
            result = lookup_52660(key, 3, 5, node, hooks, *absent)
            check("null output returns before using key",
                  result == 0 and hooks.events == [] and node.fields == {})


def test_null_links_preserve_the_lower_bound_candidate():
    for null in (None, 0, 1 << 64):
        for root, expected in (
                (null, None),
                (TreeNode(2, right=null), None),
                (TreeNode(4, left=null), 4),
                (TreeNode(4, left=TreeNode(2, right=null)), 4),
                (TreeNode(2, right=TreeNode(5, left=null)), None),
                (TreeNode(3, left=null), 3)):
            node = Node(Key(root))
            hooks = RecordingHooks()
            flag = finalize_6c680(node, 3, 5, hooks)
            fields = {FLAG_OFFSET: int(expected is not None)}
            calls = ["aux_lookup"]
            if expected is not None:
                fields[OUT1_OFFSET] = expected
                calls.append("payload")
            calls.append("aux_release")
            check("lower bound and exclusive upper limit",
                  flag == fields[FLAG_OFFSET] and node.fields == fields)
            check("one release on each walk exit",
                  [event[0] for event in hooks.events] == calls)


def test_model_objects_and_out_flags_are_exact():
    def refused(call):
        try:
            call()
        except ValueError:
            return True
        return False

    hooks = RecordingHooks()
    check("foreign node refused",
          refused(lambda: finalize_6c680(object(), 5, 20, hooks)))
    check("foreign key refused",
          refused(lambda: lookup_52660(object(), 5, 20, Node(), hooks)))
    tree_hooks = RecordingHooks()
    check("non-modelled tree node refused",
          refused(lambda: lookup_52660(Key(5), 5, 20, Node(),
                                       tree_hooks)))
    check("tree refusal still releases",
          [event[0] for event in tree_hooks.events]
          == ["aux_lookup", "aux_release"])
    check("truthy out-flag spelling refused",
          refused(lambda: lookup_52660(Key(TreeNode(10)), 5, 20, Node(),
                                       hooks, out1_present="false")))
    node = Node(None)
    node.fields = []
    check("mutated fields refused",
          refused(lambda: finalize_6c680(node, 5, 20, hooks)))
    check("refusals ran no callees", hooks.events == [])
    # The genuine shapes still run end to end.
    node = Node(Key(TreeNode(10)))
    check("genuine finalize still works",
          finalize_6c680(node, 5, 20, RecordingHooks()) == 1)


def test_hooks_are_bound_once():
    # Validation must bind the callees it checks: a hooks object
    # whose properties return a callable on the validation read
    # and a non-callable (42) on any later read previously passed
    # validation and then crashed raw with TypeError at the
    # hooks.aux_lookup call site. Each hook is read exactly once
    # and the validated objects are the ones called.
    class LyingHooks:
        def __init__(self):
            self.events = []
            self.reads = {}

        def _hook(self, name):
            self.reads[name] = self.reads.get(name, 0) + 1
            if self.reads[name] > 1:
                return 42
            return lambda *args: self.events.append((name,) + args)

        @property
        def aux_lookup(self):
            return self._hook("aux_lookup")

        @property
        def aux_release(self):
            return self._hook("aux_release")

        @property
        def payload(self):
            return self._hook("payload")

    node = Node(Key(TreeNode(10)))
    hooks = LyingHooks()
    check("lying hooks bound once",
          lookup_52660(node.key, 5, 20, node, hooks) == 1)
    check("lying hooks call order",
          [event[0] for event in hooks.events]
          == ["aux_lookup", "payload", "aux_release"])
    check("each hook read exactly once",
          hooks.reads == {"aux_lookup": 1, "aux_release": 1,
                          "payload": 1})


def test_cyclic_tree_walk_refused_and_releases():
    # A left child pointing back at itself (key >= value1, so
    # the walk keeps descending left) looped forever holding
    # the auxiliary structure. Refuse on the revisit, with the
    # aux release still running exactly once and nothing
    # written.
    root = TreeNode(10)
    root.left = root
    node = Node(Key(root))
    hooks = RecordingHooks()
    try:
        lookup_52660(node.key, 5, 20, node, hooks)
    except ValueError:
        check("cyclic walk raises", True)
    else:
        check("cyclic walk raises", False)
    check("cyclic walk releases aux once",
          [event[0] for event in hooks.events]
          == ["aux_lookup", "aux_release"])
    check("cyclic walk writes nothing", node.fields == {})



def test_deleted_modelled_fields_refused():
    # A modelled field deleted after construction refuses with
    # ValueError, not a raw AttributeError; a deleted key slot
    # refuses before any callee runs.
    node = Node(Key(TreeNode(10)))
    del node.key
    hooks = RecordingHooks()
    try:
        finalize_6c680(node, 5, 20, hooks)
    except ValueError:
        check("deleted node key refused", True)
    else:
        check("deleted node key refused", False)
    check("deleted node key calls nothing", hooks.events == [])

    for slot in ("root", "header"):
        node = Node(Key(TreeNode(10)))
        delattr(node.key, slot)
        hooks = RecordingHooks()
        try:
            lookup_52660(node.key, 5, 20, node, hooks)
        except ValueError:
            check("deleted key %s refused" % slot, True)
        else:
            check("deleted key %s refused" % slot, False)
        check("deleted key %s calls nothing" % slot,
              hooks.events == [])

    for slot in ("key", "left"):
        node = Node(Key(TreeNode(10)))
        delattr(node.key.root, slot)
        hooks = RecordingHooks()
        try:
            lookup_52660(node.key, 5, 20, node, hooks)
        except ValueError:
            check("deleted tree %s refused" % slot, True)
        else:
            check("deleted tree %s refused" % slot, False)
        check("deleted tree %s releases aux once" % slot,
              [event[0] for event in hooks.events]
              == ["aux_lookup", "aux_release"])

    node = Node(Key(TreeNode(10)))
    del node.fields
    hooks = RecordingHooks()
    try:
        finalize_6c680(node, 5, 20, hooks)
    except ValueError:
        check("deleted node fields refused", True)
    else:
        check("deleted node fields refused", False)


def test_forged_header_sentinel_refused():
    # The header sentinel is the distinct object Key builds for
    # key +0xca8, and not-found is identity against it. A forged
    # header -- above all one aliasing the matched tree node,
    # which used to report a genuine in-range field not-found
    # with no write/payload -- refuses before any callee runs.
    for label, forge in (
            ("alias root", lambda key: key.root),
            ("other tree node", lambda key: TreeNode(10)),
            ("string", lambda key: "header"),
            ("none", lambda key: None),
            ("qword spelling", lambda key: TREE_HEADER_OFFSET),
            ("bool", lambda key: True),
            ("list", lambda key: [])):
        node = Node(Key(TreeNode(10)))
        node.key.header = forge(node.key)
        hooks = RecordingHooks()
        try:
            lookup_52660(node.key, 5, 20, node, hooks)
        except ValueError:
            check("forged header %s refused" % label, True)
        else:
            check("forged header %s refused" % label, False)
        check("forged header %s calls nothing" % label,
              hooks.events == [])
        check("forged header %s writes nothing" % label,
              node.fields == {})

    # The genuine sentinel still matches and writes as before.
    node = Node(Key(TreeNode(10)))
    hooks = RecordingHooks()
    check("genuine header still matches",
          lookup_52660(node.key, 5, 20, node, hooks) == 1
          and node.fields == {OUT1_OFFSET: 10})


def test_fields_read_from_exact_stored_slots():
    # A deleted slot spelled by a class attribute, or respelled
    # as a str-subclass instance-dict key, is not the stored
    # field: refuse before the walk searches it.
    class SubStr(str):
        pass

    node = Node(Key(TreeNode(10)))
    del node.key
    Node.key = Key(TreeNode(10))
    hooks = RecordingHooks()
    try:
        finalize_6c680(node, 5, 20, hooks)
    except ValueError:
        check("class-attribute key slot refused", True)
    else:
        check("class-attribute key slot refused", False)
    finally:
        del Node.key
    check("class-attribute refusal calls nothing",
          hooks.events == [])

    node = Node(Key(TreeNode(10)))
    state = node.key.__dict__
    state[SubStr("root")] = state.pop("root")
    hooks = RecordingHooks()
    try:
        lookup_52660(node.key, 5, 20, node, hooks)
    except ValueError:
        check("str-subclass root slot refused", True)
    else:
        check("str-subclass root slot refused", False)
    check("str-subclass refusal calls nothing", hooks.events == [])

    node = Node(Key(TreeNode(10)))
    del node.key.root.key
    TreeNode.key = 10
    hooks = RecordingHooks()
    try:
        lookup_52660(node.key, 5, 20, node, hooks)
    except ValueError:
        check("class-attribute tree key refused", True)
    else:
        check("class-attribute tree key refused", False)
    finally:
        del TreeNode.key
    check("tree refusal still releases aux once",
          [event[0] for event in hooks.events]
          == ["aux_lookup", "aux_release"])
    check("exact stored slots still finalize",
          finalize_6c680(Node(Key(TreeNode(10))), 5, 20,
                         RecordingHooks()) == 1)


def test_root_reloaded_after_aux_lookup():
    # 0x5d526b8 calls 0x606ca40 before 0x5d526bd loads key->root (0xcb0(%r13)).
    # 1. aux_lookup populates a previously empty tree.
    class PopulateHooks(RecordingHooks):
        def aux_lookup(self, aux, value1, value2, node):
            super().aux_lookup(aux, value1, value2, node)
            aux.root = TreeNode(12)

    node = Node(Key(None))
    hooks = PopulateHooks()
    check("post-lock populated root matches",
          lookup_52660(node.key, 5, 20, node, hooks) == 1
          and node.fields == {OUT1_OFFSET: 12})
    check("post-lock populated root call order",
          [e[0] for e in hooks.events]
          == ["aux_lookup", "payload", "aux_release"])

    # 2. aux_lookup clears an existing tree before the walk.
    class ClearHooks(RecordingHooks):
        def aux_lookup(self, aux, value1, value2, node):
            super().aux_lookup(aux, value1, value2, node)
            aux.root = None

    node2 = Node(Key(TreeNode(10)))
    hooks2 = ClearHooks()
    check("post-lock cleared root returns 0",
          lookup_52660(node2.key, 5, 20, node2, hooks2) == 0
          and node2.fields == {})
    check("post-lock cleared root releases aux",
          [e[0] for e in hooks2.events] == ["aux_lookup", "aux_release"])

    # 3. aux_lookup deletes key.root -> ValueError with aux_release in finally.
    class DeleteRootHooks(RecordingHooks):
        def aux_lookup(self, aux, value1, value2, node):
            super().aux_lookup(aux, value1, value2, node)
            del aux.root

    node3 = Node(Key(TreeNode(10)))
    hooks3 = DeleteRootHooks()
    try:
        lookup_52660(node3.key, 5, 20, node3, hooks3)
    except ValueError:
        check("post-lock deleted root raises", True)
    else:
        check("post-lock deleted root raises", False)
    check("post-lock deleted root still releases aux",
          [e[0] for e in hooks3.events] == ["aux_lookup", "aux_release"])


def main():
    test_constants()
    test_output_gate_precedes_key_and_tree_walk()
    test_null_links_preserve_the_lower_bound_candidate()
    test_wrapper_null_node_raises()
    test_wrapper_null_key_stores_zero_and_calls_nothing()
    test_lookup_null_key_raises()
    test_lookup_null_out_returns_zero_without_calls()
    test_empty_tree_returns_zero_after_aux_and_release()
    test_no_candidate_returns_zero()
    test_candidate_at_upper_bound_returns_zero()
    test_range_match_writes_and_orders_calls()
    test_lower_bound_picks_smallest_not_below()
    test_walk_goes_right_below_and_left_above()
    test_wrapper_stores_lookup_result()
    test_unsigned_max_boundaries()
    test_comparisons_at_qword_width()
    test_native_width_exactness()
    test_payload_exception_still_releases()
    test_null_qword_key_spelling()
    test_model_objects_and_out_flags_are_exact()
    test_hooks_are_bound_once()
    test_cyclic_tree_walk_refused_and_releases()
    test_deleted_modelled_fields_refused()
    test_forged_header_sentinel_refused()
    test_fields_read_from_exact_stored_slots()
    test_root_reloaded_after_aux_lookup()
    print("%d checks pass" % len(CHECKS))


if __name__ == "__main__":
    main()
