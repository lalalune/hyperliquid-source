"""Tests for tools/member_tree_teardown_573f0_115.py.

Plain test_* functions so they run under pytest and by direct
invocation (pytest is not installed on this VM).
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
from member_tree_teardown_573f0_115 import teardown as run_teardown


def _node(next_id=None, child_id=None, string=("s", None)):
    return {"next": next_id, "child": child_id, "string": string}


def test_null_root_destroys_nothing():
    assert run_teardown(None, {}) == []


def test_single_short_string_node():
    nodes = {"a": _node(string=("hi", None))}
    assert run_teardown("a", nodes) == [
        ("member_call", "a", 0x5D35C30),
        ("dispose_string", "a", "manual", "short"),
        ("free_node", "a", 0x58),
    ]


def test_single_heap_string_node():
    nodes = {"a": _node(string=("hello", 0x20))}
    ops = run_teardown("a", nodes)
    assert ops[1] == ("dispose_string", "a", "manual", "sized", 0x21)
    assert ops[2] == ("free_node", "a", 0x58)


def test_member_call_precedes_string_precedes_free():
    nodes = {"a": _node(child_id="b"), "b": _node()}
    ops = run_teardown("a", nodes)
    kinds = [op[0] for op in ops]
    assert kinds == ["member_call", "dispose_string", "free_node",
                     "member_call", "dispose_string", "free_node"]
    assert ops[0][1] == "b" and ops[3][1] == "a"


def test_post_order_siblings_and_children():
    # root a: child b (with next sibling c), next sibling d.
    # Order: b subtree, a, then d (d has no child).
    nodes = {
        "a": _node(next_id="d", child_id="b"),
        "b": _node(next_id="c"),
        "c": _node(),
        "d": _node(),
    }
    freed = [op[1] for op in run_teardown("a", nodes) if op[0] == "free_node"]
    assert freed == ["b", "c", "a", "d"]


def test_depth_nine_frame_reset():
    # A 10-deep child chain: depths 0..9. Post-order frees deepest
    # first. Depth 9 is a fresh recursion root, so it uses the manual
    # idiom again, while depths 5..8 use _M_dispose.
    ids = [f"n{i}" for i in range(10)]
    nodes = {}
    for i, nid in enumerate(ids):
        nodes[nid] = _node(child_id=ids[i + 1] if i + 1 < 10 else None)
    ops = run_teardown(ids[0], nodes)
    disposes = {op[1]: op[2] for op in ops if op[0] == "dispose_string"}
    assert disposes["n9"] == "manual"
    for i in (5, 6, 7, 8):
        assert disposes[f"n{i}"] == "m_dispose"
    for i in (0, 1, 2, 3, 4):
        assert disposes[f"n{i}"] == "manual"
    freed = [op[1] for op in ops if op[0] == "free_node"]
    assert freed == list(reversed(ids))


def test_cyclic_graph_raises():
    nodes = {"a": _node(child_id="b"), "b": _node(child_id="a")}
    try:
        run_teardown("a", nodes)
    except ValueError:
        return
    raise AssertionError("cyclic graph did not raise")


def test_capacity_read_at_qword_width_manual_arm_only():
    nodes = {"a": _node(string=("hello", (1 << 64) + 7))}
    assert run_teardown("a", nodes)[1] == (
        "dispose_string", "a", "manual", "sized", 8)
    nodes = {"a": _node(string=("hello", -1))}
    assert run_teardown("a", nodes)[1][4] == 0
    nodes = {"a": _node(string=("hello", True))}
    try:
        run_teardown("a", nodes)
    except ValueError:
        pass
    else:
        raise AssertionError("bool capacity accepted")
    # At m_dispose levels the capacity is the callee's business:
    # this routine never reads it, even malformed.
    nodes = {}
    for i in range(6):
        nodes["n%d" % i] = _node(
            child_id="n%d" % (i + 1) if i < 5 else None,
            string=("s", True if i == 5 else None))
    ops = run_teardown("n0", nodes)
    assert ("dispose_string", "n5", "m_dispose") in ops


def test_exact_shapes_refused():
    class Q(int):
        pass

    for fn, label in [
        (lambda: run_teardown("a", {"a": _node(string=("s", Q(7)))}),
         "int-subclass capacity did not raise"),
        (lambda: run_teardown("a", [("a", _node())]),
         "non-map nodes did not raise"),
        (lambda: run_teardown("a", {"a": _node(string="ab")}),
         "string pair did not raise"),
    ]:
        try:
            fn()
        except ValueError:
            pass
        else:
            raise AssertionError(label)


def test_exact_node_shapes_and_revisits_refused():
    class S(str):
        pass

    for fn, label in [
        (lambda: run_teardown("a", {"a": dict(_node(), extra=1)}),
         "extra node field did not raise"),
        (lambda: run_teardown("a", {"a": {"next": None, "child": None}}),
         "missing string field did not raise"),
        (lambda: run_teardown("a", {"a": {S("next"): None, "child": None,
                                      "string": ("s", None)}}),
         "str-subclass node key did not raise"),
        (lambda: run_teardown("zzz", {"a": _node()}),
         "missing root node did not raise"),
        (lambda: run_teardown("a", {"a": _node(next_id=[])}),
         "unhashable next id did not raise"),
        (lambda: run_teardown(None, "junk"),
         "non-map nodes with null root did not raise"),
        (lambda: run_teardown("a", {
            "a": _node(next_id="d", child_id="b"),
            "b": _node(),
            "d": _node(child_id="b")}),
         "shared node freed twice did not raise"),
    ]:
        try:
            fn()
        except ValueError:
            pass
        else:
            raise AssertionError(label)


def test_pointer_links_read_at_qword_width():
    # The root and the +0x10/+0x18 links are pointer qwords, as in
    # the recursive-teardown sibling (0x5f53f50): a wide zero is the
    # null link, and a wide spelling addresses the masked node.
    assert run_teardown(0, {}) == []
    assert run_teardown(1 << 64, {}) == []
    nodes = {5: _node(next_id=1 << 64, child_id=0)}
    freed = [op[1] for op in run_teardown((1 << 64) + 5, nodes)
             if op[0] == "free_node"]
    assert freed == [5]
    nodes = {(1 << 64) + 5: _node()}
    freed = [op[1] for op in run_teardown(5, nodes)
             if op[0] == "free_node"]
    assert freed == [5]


def test_pointer_alias_spellings_refused():
    # Bool/float/subclass spellings must not alias the address they
    # equal (False == 0, 1.0 == 1), and two keys masking to one
    # address collide instead of one silently shadowing the other.
    class Q(int):
        pass

    for fn, label in [
        (lambda: run_teardown(False, {0: _node()}),
         "bool root aliased the null address"),
        (lambda: run_teardown(1.0, {1: _node()}),
         "float root aliased address 1"),
        (lambda: run_teardown(Q(5), {5: _node()}),
         "int-subclass root did not raise"),
        (lambda: run_teardown("a", {"a": _node(next_id=False)}),
         "bool next link did not raise"),
        (lambda: run_teardown("a", {"a": _node(child_id=1.0),
                                    1: _node()}),
         "float child link aliased address 1"),
        (lambda: run_teardown(5, {5: _node(),
                                   (1 << 64) + 5: _node()}),
         "colliding node keys did not raise"),
        (lambda: run_teardown(1, {True: _node()}),
         "bool node key aliased address 1"),
    ]:
        try:
            fn()
        except ValueError:
            pass
        else:
            raise AssertionError(label)


def test_deep_child_chain_beyond_recursion_limit():
    # A valid child chain far deeper than Python's recursion
    # limit: the binary descends on its native stack (frame
    # restarting every 9 levels), so the model must walk it on
    # an explicit stack instead of dying with RecursionError.
    depth = 5000
    ids = ["n%d" % i for i in range(depth)]
    nodes = {}
    for i, nid in enumerate(ids):
        nodes[nid] = _node(child_id=ids[i + 1] if i + 1 < depth else None)
    ops = run_teardown(ids[0], nodes)
    freed = [op[1] for op in ops if op[0] == "free_node"]
    assert freed == list(reversed(ids))
    disposes = {op[1]: op[2] for op in ops if op[0] == "dispose_string"}
    # Deepest node is at absolute depth 4999; 4999 % 9 == 4, a
    # manual-idiom level, and depth 4995 % 9 == 0 restarts manual.
    assert disposes[ids[-1]] == "manual"
    assert disposes[ids[4995]] == "manual"
    assert disposes[ids[4994]] == "m_dispose"


def test_string_text_must_be_exact_text():
    # The string pair is (text, heap_capacity): every other slot
    # is exact-checked, but a non-text first slot (bool/int/bytes/
    # None) or a str subclass was disposed as if it were text.
    class S(str):
        pass

    for text in (123, True, None, b"hi", S("hi")):
        try:
            run_teardown("a", {"a": _node(string=(text, None))})
        except ValueError:
            pass
        else:
            raise AssertionError("non-exact string text %r accepted" % (text,))
    # Exact text still disposes on both idiom arms.
    assert run_teardown("a", {"a": _node(string=("hi", None))})[1] == (
        "dispose_string", "a", "manual", "short")


import unittest as _unittest_2045
def _pinned_constants_refused_2045():
    # NODE_SIZE rebound to 0x60 silently changed the node sized-delete
    # size; MASK64 deleted was never read for a token id with a short
    # string.
    import member_tree_teardown_573f0_115 as mod
    names = ('MEMBER_CALL', 'NODE_SIZE', 'FRAME_LEVELS', 'MANUAL_LEVELS',
             'MASK64',)
    saved = {name: getattr(mod, name) for name in names}
    def refused():
        try:
            mod.teardown('a', {'a': {'next': None, 'child': None, 'string': ('hi', None)}})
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
        mod.NODE_SIZE = 0x60
        try:
            refused()
        finally:
            mod.NODE_SIZE = saved['NODE_SIZE']
        del mod.MASK64
        try:
            refused()
        finally:
            mod.MASK64 = saved['MASK64']
    finally:
        for name, value in saved.items():
            setattr(mod, name, value)
    assert mod.teardown('a', {'a': {
        'next': None, 'child': None,
        'string': ('hi', None)}}) == [
        ('member_call', 'a', 0x5D35C30),
        ('dispose_string', 'a', 'manual', 'short'),
        ('free_node', 'a', 0x58)]
    assert mod.teardown('a', {'a': {
        'next': None, 'child': None,
        'string': ('hello', 0x20)}})[1] == (
        'dispose_string', 'a', 'manual', 'sized', 0x21)
    assert mod.teardown(None, {}) == []



class PinnedConstantsRefused2045(_unittest_2045.TestCase):
    def test_pinned_constants_refused_2045(self):
        _pinned_constants_refused_2045()
