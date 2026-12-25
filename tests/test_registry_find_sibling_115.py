#!/usr/bin/env python3
"""Tests for tools/registry_find_sibling_115.py (RE-001, node #115).

Run directly with python3 (pytest is not installed on this VM):

    python3 tests/test_registry_find_sibling_115.py

Every check is counted; the script prints the total and exits
non-zero on the first failure. The delegate/node virtuals
(slot 0x28/0x40/0x48/0x50/0x68/0x78) are supplied by small
recording stubs, because the binary reaches them through the
object's vtable and their bodies are delegate-provided, not
part of this packet.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import registry_find_sibling_115 as m

CHECKS = 0


def check(cond, label):
    global CHECKS
    CHECKS += 1
    if not cond:
        raise AssertionError("check %d failed: %s" % (CHECKS, label))


def eq(got, want, label):
    check(got == want, "%s: got %r, want %r" % (label, got, want))


def slot50_recorder(log, result=None):
    def slot50(out, obj, value, found, name, arg7, extra):
        log.append((obj, value, found, name, arg7, extra))
        return result if result is not None else m.Status.ok()
    return slot50


def make_node(**kw):
    return m.ConfigNode(**kw)


def make_value(**kw):
    shared = m.SharedControl()
    kw.setdefault("shared", shared)
    return m.Value(**kw), shared


# --- ends_with (0x61d1390) -------------------------------------------
eq(m.ends_with("abc.id", ".id"), 1, "ends_with .id")
eq(m.ends_with("abc", ".id"), 0, "ends_with missing")
eq(m.ends_with("", ".id"), 0, "ends_with empty haystack")
eq(m.ends_with("x", ""), 1, "ends_with empty suffix")
eq(m.ends_with(".id", ".id"), 1, "ends_with exact")
eq(m.ends_with("ab.id", ".idx"), 0, "ends_with longer suffix")
eq(m.ends_with("abcid", "id"), 1, "ends_with id")
eq(m.ends_with("abc", "abcd"), 0, "ends_with suffix too long")

# --- str_compare (0x61d13e0) -----------------------------------------
# A starts-with predicate: 0x61d140e zeroes eax on a memcmp mismatch
# over min(len a, len b) bytes, and 0x61d1414 / 0x61d142d set al when
# that minimum equals len b.
eq(m.str_compare("abc", "abc"), 1, "str_compare equal")
eq(m.str_compare("a", "b"), 0, "str_compare less")
eq(m.str_compare("b", "a"), 0, "str_compare greater")
eq(m.str_compare("ab", "abc"), 0, "str_compare prefix short")
eq(m.str_compare("abc", "ab"), 1, "str_compare prefix long")
eq(m.str_compare("a", ""), 1, "str_compare empty prefix")
eq(m.str_compare("", ""), 1, "str_compare empty")
eq(m.str_compare("", "a"), 0, "str_compare empty vs a")

# --- shared release (0x609aafb inline, 0x5d35070) ---------------------
ctl = m.SharedControl("obj")
ctl.release()
eq((ctl.use_count, ctl.weak_count, ctl.disposed, ctl.destroyed),
   (0, 0, True, True), "release (1, 1) zeroes both counts")
ctl = m.SharedControl("obj")
ctl.weak_count = 2
ctl.release()
eq((ctl.use_count, ctl.weak_count, ctl.disposed, ctl.destroyed),
   (0, 1, True, False), "release keeps a weakly held control")
ctl = m.SharedControl("obj")
ctl.use_count = (1 << 32) + 2
ctl.release()
eq((ctl.use_count, ctl.disposed), (1, False),
   "release decrements at dword width")

# --- parser status operands (0x60c16ea..0x60c1703) --------------------
for bad_text, message in (("a", m.MSG_MISMATCHED_PAIR),
                          ("a;b=1", m.MSG_UNEXPECTED_CHAR),
                          ("=1", m.MSG_EMPTY_KEY),
                          ("a={x", m.MSG_MISMATCHED_BRACES),
                          ("a={x}y", m.MSG_UNEXPECTED_AFTER_NESTED)):
    eq(m.parse_options(bad_text, m.OptionsMap()).msg, message,
       "parser message is the first operand")
# 0x609a148 test %al,%al reads the code byte only.
eq(m.Status(0x100).is_ok(), True, "status code tested at byte width")

# --- move_assign (0x60b79e0) ------------------------------------------
holder = [""]
m.move_assign(holder, "hello")
eq(holder[0], "hello", "move_assign delivers")

# --- hash_bytes --------------------------------------------------------
eq(m.hash_bytes(b""), m.hash_bytes(b""), "hash stable")
check(m.hash_bytes(b"a") != m.hash_bytes(b"b"), "hash differs")
check(m.hash_bytes("Statistics") != 0, "hash nonzero")

# --- name_lookup, linear walk (0x60ba0b0) -----------------------------
table = m.NameTable([m.TableNode("alpha", kind=0x13),
                     m.TableNode("beta", kind=0x15),
                     m.TableNode("gamma", kind=0x16)])
out = [""]
node = m.name_lookup("beta", table, out)
check(node is table.nodes[1], "lookup exact node")
eq(out[0], "beta", "lookup exact out")
out = ["keep"]
eq(m.name_lookup("delta", table, out), None, "lookup miss")
eq(out[0], "keep", "lookup miss leaves out")
# Dotted: prefix kind 0x13 / 0x15 / 0x16 admit, others do not.
for kind, ok in ((0x13, True), (0x15, True), (0x16, True),
                 (0x14, False), (0x17, False), (0, False)):
    t2 = m.NameTable([m.TableNode("pre", kind=kind)])
    o = [""]
    n = m.name_lookup("pre.suf", t2, o)
    if ok:
        check(n is t2.nodes[0], "dotted kind %#x admits" % kind)
        eq(o[0], "suf", "dotted kind %#x out" % kind)
    else:
        eq(n, None, "dotted kind %#x rejects" % kind)
        eq(o[0], "", "dotted kind %#x out untouched" % kind)
eq(m.name_lookup("nodot", table, ["x"]), None, "lookup no dot")
eq(m.name_lookup(".lead", table, ["x"]), None, "lookup dot at 0")
o = [""]
n = m.name_lookup("pre.", m.NameTable(
    [m.TableNode("pre", kind=0x13)]), o)
check(n is not None, "lookup trailing dot returns node")
eq(o[0], "", "lookup trailing dot out is empty suffix")

# --- hash_name_find (0x60b84b0) ----------------------------------------
many = [m.TableNode("k%02d" % i, kind=0x13) for i in range(25)]
htab = m.NameTable(many, bucket_count=7)
found = m.hash_name_find("k07", htab)
check(found is many[7], "hash find k07")
eq(m.hash_name_find("k99", htab), None, "hash find miss")
# The >20 path of name_lookup uses the hash find.
o = [""]
n = m.name_lookup("k20", htab, o)
check(n is many[20], "lookup hash path")
eq(o[0], "k20", "lookup hash path out")

# --- element_scan (0x6096f40) ------------------------------------------
elems = [
    m.TableEntry("e0", table=m.NameTable(
        [m.TableNode("aa", kind=0x13)]), field20=0x1111),
    m.TableEntry("e1", table=None, field20=0x2222),
    m.TableEntry("e2", table=m.NameTable(
        [m.TableNode("bb", kind=0x15)]), field20=0x3333),
]
o = [""]
node, f20 = m.element_scan(elems, "bb", o)
check(node is not None and node.name == "bb", "scan second element")
eq(f20, 0x3333, "scan field20")
eq(o[0], "bb", "scan out")
o = [""]
node, f20 = m.element_scan(elems, "zz", o)
eq(node, None, "scan miss node")
eq(f20, None, "scan miss field20")
o = [""]
node, f20 = m.element_scan(elems, "aa", o)
check(node is not None and node.name == "aa", "scan first element")
eq(f20, 0x1111, "scan first field20")

# --- delegate_impl / fallback_delegate (0x6097110 / 0x6097150) ---------
seen = []
def slot48(out, obj, value, ctx_map, flag):
    seen.append(flag)
    return m.Status.build(4, 0, "from48", "x")
nd = make_node(slot_0x48=slot48)
st = m.delegate_impl(m.Status.ok(), nd, None, None, 7)
eq(st.code, 4, "delegate_impl code")
eq(st.msg, "from48: x", "delegate_impl msg")
eq(seen, [7], "delegate_impl flag passes through")
seen.clear()
st = m.fallback_delegate(m.Status.ok(), nd, None, None)
eq(seen, [0], "fallback_delegate flag is 0")

# --- zero_stub (0x60956f0) ---------------------------------------------
eq(m.zero_stub(m.Status.ok()), m.Status.ok(), "zero_stub ok")

# --- kind_dispatch (0x609b700) -----------------------------------------
log = []
nd = make_node(slot_0x50=slot50_recorder(log))
# Equal names -> slot-0x50 regardless of kind.
st = m.kind_dispatch(m.Status.ok(), None, nd,
                     m.TableNode("n", kind=0x99), "same", "same",
                     "a7", 0x42)
eq(st.code, 0, "kind equal names ok")
eq(len(log), 1, "kind equal names calls slot50")
eq(log[0][3], "same", "kind equal names arg")
eq(log[0][5], 0x42, "kind equal names extra")
# Kind 0x13 / 0x15 with different names -> slot-0x50.
for kind in (0x13, 0x15):
    log.clear()
    st = m.kind_dispatch(m.Status.ok(), None, nd,
                         m.TableNode("n", kind=kind), "aa", "bb",
                         "a7", 0x42)
    eq(st.code, 0, "kind %#x slot50" % kind)
    eq(len(log), 1, "kind %#x called" % kind)
# Other kinds -> code 1 "Could not find option: <str_b>".
for kind in (0x14, 0x17, 0, 0x12):
    st = m.kind_dispatch(m.Status.ok(), None, nd,
                         m.TableNode("n", kind=kind), "aa", "bb",
                         "a7", 0x42)
    eq(st.code, 1, "kind %#x error code" % kind)
    eq(st.msg, "Could not find option: : bb",
       "kind %#x error msg" % kind)
# Kind 0x16 recurses into the entry (0x609b808..0x609b80f):
# %r8 stays str_a (name5) and %rbp=str_b goes into %r9 (key6).
# With str_a != str_b, arg7="a7", and empty memory (node=None),
# _dot_id_variant1 falls through to delegate.slot_0x50 with key6=str_b.
log.clear()
rec_delegate = make_node(slot_0x50=slot50_recorder(log))
found16 = m.TableNode("n", kind=0x16, sub_first=0, flags=0)
val, shared = make_value()
st = m.kind_dispatch(m.Status.ok(), val, rec_delegate, found16,
                     "aa", "bb", "a7", 0x5000)
eq(st.code, 0, "kind 0x16 recursion ok")
eq(len(log), 1, "kind 0x16 recursion calls slot50 once")
eq(log[0][3], "bb", "kind 0x16 recursion name is str_b")
eq(log[0][4], "a7", "kind 0x16 recursion arg7")
eq(shared.use_count, 1, "kind 0x16 recursion releases copy")

# When str_a != str_b and arg7 is empty, _dot_id_variant1 returns ok
# without calling slot_0x50 (previously name5=str_b==key6 wrongly took slot_0x50).
log.clear()
st = m.kind_dispatch(m.Status.ok(), val, rec_delegate, found16,
                     "aa", "bb", "", 0x5000)
eq(st.code, 0, "kind 0x16 empty arg7 returns ok")
eq(len(log), 0, "kind 0x16 empty arg7 skips slot50 when str_a != str_b")

# With has_value=1 and null resolved node, error message carries name5=str_a.
v_hv, _ = make_value(has_value=1)
st = m.kind_dispatch(m.Status.ok(), v_hv, rec_delegate, found16,
                     "outer.opt", "opt", "val", 0x5000)
eq(st.code, 4, "kind 0x16 has_value null node code 4")
eq(st.msg, "Option not changeable: outer.opt",
   "kind 0x16 has_value null node reports name5=str_a")

# With resolved child node via memory and str_a != str_b, variant 1 routes
# prefix-matched key6 + '=' to find_e70 instead of short-circuiting to slot_0x50.
seen48_rec = []
child_node = make_node(
    slot_0x78=lambda o: "child",
    slot_0x48=lambda out, o, v, mp, fl: (
        seen48_rec.append(dict(mp.items())),
        m.Status.build(0, 0, None))[1],
)
log.clear()
st = m.kind_dispatch(m.Status.ok(), val, rec_delegate, found16,
                     "outer.child.k", "child.k", "x=9", 0x5000,
                     memory={0x5000: child_node})
eq(st.code, 0, "kind 0x16 resolved child find_e70 ok")
eq(len(log), 0, "kind 0x16 resolved child skips delegate slot50")
eq(seen48_rec, [{"x": "9"}], "kind 0x16 resolved child invokes find_e70")

# --- resolve_no_equals (0x609b8a0) --------------------------------------
log.clear()
nd = make_node(
    slot_0x68=lambda obj, k: "found-name",
    slot_0x50=slot50_recorder(log),
    elements=[m.TableEntry("e", table=m.NameTable(
        [m.TableNode("found-name", kind=0x13)]), field20=0x77)])
st = m.resolve_no_equals(m.Status.ok(), None, nd, "key6", "a7")
eq(st.code, 0, "resolve_no_equals ok")
eq(len(log), 1, "resolve_no_equals dispatches")
eq(log[0][3], "found-name", "resolve_no_equals name")
eq(log[0][5], 0x77, "resolve_no_equals extra is field20")
nd2 = make_node(
    slot_0x68=lambda obj, k: "missing",
    elements=[m.TableEntry("e", table=m.NameTable(
        [m.TableNode("other", kind=0x13)]))])
st = m.resolve_no_equals(m.Status.ok(), None, nd2, "key6", "a7")
eq(st.code, 1, "resolve_no_equals miss code")
eq(st.msg, "Could not find option: : key6",
   "resolve_no_equals miss msg")

# --- find_e70 (0x6099e70) ------------------------------------------------
# Empty arg7, +0x03 clear -> ok; +0x03 set -> slot-0x28.
nd = make_node(slot_0x28=lambda o, v: m.Status.build(7, 0, "s28", ""))
v, _ = make_value(code=0)
eq(m.find_e70(nd, v, ""), m.Status.ok(), "e70 empty b03 clear")
v, _ = make_value(code=0x03000000)
st = m.find_e70(nd, v, "")
eq(st.code, 7, "e70 empty b03 set calls slot28")
# ';' path: parse ok -> delegate_impl with the parsed map.
seen48 = []
def slot48b(out, obj, value, ctx_map, flag):
    seen48.append(dict(ctx_map.items()))
    return m.Status.build(2, 0, "did48", "")
nd = make_node(slot_0x48=slot48b)
v, _ = make_value()
st = m.find_e70(nd, v, "a=1;b=2")
eq(st.code, 2, "e70 parse path delegates")
eq(seen48, [{"a": "1", "b": "2"}], "e70 parse path map")
# '=' path: same, through '='.
seen48.clear()
st = m.find_e70(nd, v, "a=1")
eq(st.code, 2, "e70 equals path delegates")
eq(seen48, [{"a": "1"}], "e70 equals path map")
# Parse failure on the ';' path: the error is kept, no delegate.
seen48.clear()
st = m.find_e70(nd, v, "a;1")
eq(st.code, 4, "e70 parse failure code")
eq(seen48, [], "e70 parse failure skips delegate")
# No ';' / '=' with the zero stub -> ok, then the +0x03 check.
nd = make_node(is_zero_stub_0x40=True,
               slot_0x28=lambda o, v: m.Status.build(7, 0, "s28", ""))
v, _ = make_value(code=0)
eq(m.find_e70(nd, v, "abc"), m.Status.ok(), "e70 zero stub ok")
v, _ = make_value(code=0x01000000)
st = m.find_e70(nd, v, "abc")
eq(st.code, 7, "e70 zero stub then slot28")
# No ';' / '=' with a real slot-0x40: error returns at once.
nd = make_node(slot_0x40=lambda o, v: m.Status.build(5, 0, "s40", ""),
               slot_0x28=lambda o, v: m.Status.build(7, 0, "s28", ""))
v, _ = make_value(code=0x01000000)
st = m.find_e70(nd, v, "abc")
eq(st.code, 5, "e70 slot40 error returns")
# Slot-0x40 ok -> falls to the +0x03 check.
nd = make_node(slot_0x40=lambda o, v: m.Status.ok(),
               slot_0x28=lambda o, v: m.Status.build(7, 0, "s28", ""))
v, _ = make_value(code=0x01000000)
st = m.find_e70(nd, v, "abc")
eq(st.code, 7, "e70 slot40 ok then slot28")

# --- entry (0x609a740) ----------------------------------------------------
def slot50_ok(log):
    return slot50_recorder(log)

# Flag-chain resolution: base + offset, one link on 0x800.
target = make_node(slot_0x50=slot50_ok([]))
mem = {0x1010: {"link": 0x2000}, 0x2000: target}
log = []
delegate = make_node(slot_0x50=slot50_recorder(log))
val, shared = make_value()
desc = m.Desc(offset=0x10, flags=0x800)
st = m.entry(m.Status.ok(), val, delegate, desc, "n", "n",
             "a7", 0x1000, mem)
eq(st.code, 0, "entry flag-chain ok")
eq(len(log), 1, "entry flag-chain reaches slot50")
check(log[0][0] is delegate, "entry flag-chain delegate obj")
eq(shared.use_count, 1, "entry releases local copy")
# Flags 0x400 and 0x200 also follow one link; 0 does not.
for flags in (0x400, 0x200):
    log.clear()
    delegate = make_node(slot_0x50=slot50_recorder(log))
    st = m.entry(m.Status.ok(), val, delegate,
                 m.Desc(offset=0x10, flags=flags), "n", "n",
                 "a7", 0x1000, mem)
    eq(st.code, 0, "entry flags %#x ok" % flags)
    eq(len(log), 1, "entry flags %#x slot50" % flags)
log.clear()
delegate = make_node(slot_0x50=slot50_recorder(log))
st = m.entry(m.Status.ok(), val, delegate,
             m.Desc(offset=0x10, flags=0), "n", "n", "a7",
             0x1000, mem)
eq(st.code, 0, "entry flags 0 ok")
eq(len(log), 1, "entry flags 0 slot50 (no deref)")
# Base null -> node null; the dispatch still runs.
log.clear()
delegate = make_node(slot_0x50=slot50_recorder(log))
st = m.entry(m.Status.ok(), val, delegate,
             m.Desc(offset=0, flags=0), "n", "n", "a7", None, {})
eq(len(log), 1, "entry base null still dispatches")
# flag_b1 set clears the copy's +0x04 byte (seen by slot-0x50).
seen_copy = []
def slot50_capture(out, obj, value, found, name, arg7, extra):
    seen_copy.append(value.has_value)
    return m.Status.ok()
delegate = make_node(slot_0x50=slot50_capture)
v, _ = make_value(has_value=1)
st = m.entry(m.Status.ok(), v, delegate,
             m.Desc(offset=0, flags=0, flag_b1=True), "n", "n",
             "a7", None, {})
eq(seen_copy, [0], "entry flag_b1 clears copy +0x04")
# key6 == "id" -> slot-0x50.
log.clear()
delegate = make_node(slot_0x50=slot50_recorder(log))
v, _ = make_value()
st = m.entry(m.Status.ok(), v, delegate,
             m.Desc(offset=0, flags=0), "other", "id", "a7",
             None, {})
eq(len(log), 1, "entry id key dispatches")
# name5 ends with ".id" -> slot-0x50.
log.clear()
delegate = make_node(slot_0x50=slot50_recorder(log))
v, _ = make_value()
st = m.entry(m.Status.ok(), v, delegate,
             m.Desc(offset=0, flags=0), "thing.id", "zzz", "a7",
             None, {})
eq(len(log), 1, "entry .id suffix dispatches")
# flag_b1 clear + has_value set + node null + arg7 -> code 4.
v, _ = make_value(has_value=1)
st = m.entry(m.Status.ok(), v, delegate,
             m.Desc(offset=0, flags=0), "nm", "other", "a7",
             None, {})
eq(st.code, 4, "entry null node + arg7 code")
eq(st.msg, "Option not changeable: nm",
   "entry null node + arg7 msg")
# Same, arg7 empty -> success.
v, _ = make_value(has_value=1)
st = m.entry(m.Status.ok(), v, delegate,
             m.Desc(offset=0, flags=0), "nm", "other", "",
             None, {})
eq(st.code, 0, "entry null node empty arg7 ok")
# Variant 1: node-name + "." equals key6, arg7 with '=' -> e70.
seen48.clear()
nd = make_node(
    slot_0x78=lambda o: "comp",
    slot_0x48=slot48b)
log.clear()
delegate = make_node(slot_0x50=slot50_recorder(log))
mem = {0x1000: nd}
v, _ = make_value()
st = m.entry(m.Status.ok(), v, delegate,
             m.Desc(offset=0, flags=0), "thing", "comp.", "a=1",
             0x1000, mem)
eq(st.code, 2, "entry variant1 equals path delegates")
eq(seen48, [{"a": "1"}], "entry variant1 equals map")
eq(len(log), 0, "entry variant1 equals skips slot50")
# Variant 1: same, arg7 without '=' -> no_equals (slot-0x68).
seen68 = []
nd = make_node(
    slot_0x78=lambda o: "comp",
    slot_0x68=lambda o, k: "comp",
    slot_0x50=slot50_recorder(log),
    elements=[m.TableEntry("e", table=m.NameTable(
        [m.TableNode("comp", kind=0x13)]), field20=0x5)])
mem = {0x1000: nd}
log.clear()
v, _ = make_value()
st = m.entry(m.Status.ok(), v, delegate,
             m.Desc(offset=0, flags=0), "thing", "comp.", "a7",
             0x1000, mem)
eq(st.code, 0, "entry variant1 no-equals ok")
eq(len(log), 1, "entry variant1 no-equals dispatches")
# Variant 1: node-name + "." is a proper prefix of key6 -> the same
# helper, not slot-0x50 (0x609a9ce, 0x609aa1b).
seen48.clear()
log.clear()
nd = make_node(slot_0x78=lambda o: "comp", slot_0x48=slot48b)
v, _ = make_value()
st = m.entry(m.Status.ok(), v, delegate,
             m.Desc(offset=0, flags=0), "thing", "comp.opt", "a=1",
             0x1000, {0x1000: nd})
eq(seen48, [{"a": "1"}], "entry variant1 prefix map")
eq(len(log), 0, "entry variant1 prefix skips slot50")
# Variant 1: node-name + "." differs from key6 -> slot-0x50.
log.clear()
nd = make_node(slot_0x78=lambda o: "other")
mem = {0x1000: nd}
v, _ = make_value()
st = m.entry(m.Status.ok(), v, delegate,
             m.Desc(offset=0, flags=0), "thing", "comp.", "a7",
             0x1000, mem)
eq(len(log), 1, "entry variant1 mismatch dispatches")
# Variant 1: arg7 empty -> success (before the node-name path).
log.clear()
nd = make_node(slot_0x78=lambda o: "comp")
mem = {0x1000: nd}
v, _ = make_value()
st = m.entry(m.Status.ok(), v, delegate,
             m.Desc(offset=0, flags=0), "thing", "comp.", "",
             0x1000, mem)
eq(st.code, 0, "entry variant1 empty arg7 ok")
eq(len(log), 0, "entry variant1 empty arg7 skips slot50")
# Variant 2: has_value set, node non-null, ".id" suffix,
# arg7 == node name -> ok; arg7 != node name -> code 4.
nd = make_node(slot_0x78=lambda o: "comp")
mem = {0x1000: nd}
v, _ = make_value(has_value=1)
st = m.entry(m.Status.ok(), v, delegate,
             m.Desc(offset=0, flags=0), "thing.id", "zzz", "comp",
             0x1000, mem)
eq(st.code, 0, "entry variant2 name match ok")
v, _ = make_value(has_value=1)
st = m.entry(m.Status.ok(), v, delegate,
             m.Desc(offset=0, flags=0), "thing.id", "zzz", "nope",
             0x1000, mem)
eq(st.code, 4, "entry variant2 name mismatch code")
eq(st.msg, "Option not changeable: thing.id",
   "entry variant2 name mismatch msg")
# Variant 2: name5 == key6 -> find_norm path. arg7 "id=foo":
# find_norm returns "foo"; node name "foo" matches; map
# empty -> ok.
nd = make_node(slot_0x78=lambda o: "foo")
mem = {0x1000: nd}
v, _ = make_value(has_value=1)
st = m.entry(m.Status.ok(), v, delegate,
             m.Desc(offset=0, flags=0), "same", "same", "id=foo",
             0x1000, mem)
eq(st.code, 0, "entry variant2 find_norm id ok")
# Same, node name differs from find_norm's out -> code 4.
nd = make_node(slot_0x78=lambda o: "bar")
mem = {0x1000: nd}
v, _ = make_value(has_value=1)
st = m.entry(m.Status.ok(), v, delegate,
             m.Desc(offset=0, flags=0), "same", "same", "id=foo",
             0x1000, mem)
eq(st.code, 4, "entry variant2 find_norm mismatch code")
eq(st.msg, "Option not changeable: same",
   "entry variant2 find_norm mismatch msg")
# Variant 2: name5 == key6 but arg7 has no '=': find_norm
# returns the name itself; node name equal -> ok.
nd = make_node(slot_0x78=lambda o: "plain")
mem = {0x1000: nd}
v, _ = make_value(has_value=1)
st = m.entry(m.Status.ok(), v, delegate,
             m.Desc(offset=0, flags=0), "same", "same", "plain",
             0x1000, mem)
eq(st.code, 0, "entry variant2 find_norm plain ok")
# Variant 2: neither .id, id, nor name equality -> no_equals.
seen68.clear()
nd = make_node(
    slot_0x78=lambda o: "comp",
    slot_0x68=lambda o, k: "comp",
    slot_0x50=slot50_recorder(log),
    elements=[m.TableEntry("e", table=m.NameTable(
        [m.TableNode("comp", kind=0x15)]), field20=0x9)])
mem = {0x1000: nd}
log.clear()
v, _ = make_value(has_value=1)
st = m.entry(m.Status.ok(), v, delegate,
             m.Desc(offset=0, flags=0), "thing", "other", "a7",
             0x1000, mem)
eq(st.code, 0, "entry variant2 fallback no_equals ok")
eq(len(log), 1, "entry variant2 fallback dispatches")

# --- find_norm / parser reuse (from #3485) -----------------------------
ctx = m.OptionsMap()
st, out_s = m.find_norm("id=foo", "fb", ctx)
eq((st.code, out_s), (0, "foo"), "find_norm id path")
ctx = m.OptionsMap()
st = m.parse_options("a=1;b=2", ctx)
eq(st.code, 0, "parse_options ok")
eq(sorted(ctx.items()), [("a", "1"), ("b", "2")],
   "parse_options pairs")
ctx = m.OptionsMap()
st = m.parse_options("a;1", ctx)
eq(st.code, 4, "parse_options bad pair")

# --- hash_bytes strided view ------------------------------------------
def _spaced(raw):
    out = bytearray()
    for byte in raw:
        out += bytes([byte, 0xEE])
    return memoryview(bytes(out))[::2]


for _raw in (b"hello", b"hello world hello!"):
    for _view in (_spaced(_raw), memoryview(_raw)[::-1],
                  memoryview(bytearray(_raw * 2)).cast(
                      "B", (2, len(_raw)))):
        try:
            m.hash_bytes(_view)
        except ValueError:
            check(True, "strided view refused")
        else:
            check(False, "strided view refused")
eq(m.hash_bytes(memoryview(b"hello")), m.hash_bytes(b"hello"),
   "contiguous view hash")


class _Blob(bytes):
    pass


for _bad in ([104, 101, 108, 108, 111], _Blob(b"hello")):
    try:
        m.hash_bytes(_bad)
    except ValueError:
        check(True, "non-exact data refused")
    else:
        check(False, "non-exact data refused")
try:
    m.hash_bytes(b"hello", True)
except ValueError:
    check(True, "bool seed refused")
else:
    check(False, "bool seed refused")


# --- entry width/bit checks (0x609a79d movslq, 0x609a861 testb $1, 0x609aaa8 cmpb) ---
# 1) desc.offset is signed 32-bit (movslq (%rcx),%rdx): 0xFFFFFFFF == -1.
t_neg = make_node(slot_0x78=lambda o: "okname")
v_hv2, _ = make_value(has_value=1)
st = m.entry(m.Status.ok(), v_hv2, delegate,
             m.Desc(offset=0xFFFFFFFF, flags=0), "x.id", "zzz", "okname",
             0x1001, {0x1000: t_neg})
eq(st.code, 0, "entry i32 sign-extended offset 0xFFFFFFFF resolves base - 1")
# 2) desc.flag_b1 tests bit 0 only (testb $1, 0xb1(%r14)): 2 has bit 0 clear.
st = m.entry(m.Status.ok(), v_hv2, delegate,
             m.Desc(offset=0, flags=0, flag_b1=2), "nm", "other", "a7",
             None, {})
eq(st.code, 4, "entry flag_b1=2 (bit 0 clear) keeps variant-2 path")
# 3) value.has_value tests low byte only (cmpb $0, 0x4(%r12)): 0x100 is 0.
log.clear()
v_hi, _ = make_value(has_value=0x100)
st = m.entry(m.Status.ok(), v_hi, delegate,
             m.Desc(offset=0, flags=0), "n", "n", "a7", None, {})
eq(st.code, 0, "entry has_value=0x100 (low byte 0) takes name_dispatch")
eq(len(log), 1, "entry has_value=0x100 calls slot50")

# Zero pointer qwords (0, 1 << 64) are treated as null across Value, element_scan, _resolve_node, and slots
for _z in (0, 1 << 64):
    _vz = m.Value(0, 0, "n", 0, 0, 0, 0, _z)
    _vzc = _vz.copy()
    check(_vzc.shared is None, "Value.copy treats zero shared qword %r as null" % (_z,))
    _vz.destroy()
    check(m.element_scan([m.TableEntry("e", table=_z)], "k", [""]) == (None, None),
          "element_scan skips zero table qword %r" % (_z,))
    check(m._resolve_node(m.Desc(offset=0x10), _z, {0x10: "hit"}) is None,
          "_resolve_node treats zero base qword %r as null" % (_z,))
    check(m._resolve_node(m.Desc(offset=0, flags=0x200), 0x1000,
                          {0x1000: {"link": _z}, 0: "bad"}) is None,
          "_resolve_node treats zero link qword %r as null" % (_z,))
    _cn = m.ConfigNode(slot_0x48=_z, slot_0x40=_z, slot_0x28=_z)
    check(m.delegate_impl(m.Status.ok(), _cn, _vzc, m.OptionsMap(), 0).is_ok(),
          "delegate_impl treats zero slot_0x48 %r as null" % (_z,))
    check(m.find_e70(_cn, m.Value(1 << 24, 0, "n", 0, 0, 0, 0, None), "x").is_ok(),
          "find_e70 treats zero slot_0x40/0x28 %r as null" % (_z,))
check(not m._is_null_qword(False), "bool False is not a null pointer qword")

print("ALL %d CHECKS PASSED" % CHECKS)
