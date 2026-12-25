#!/usr/bin/env python3
"""Tests for tools/registry_find_115.py (node #115).

Run from the repository root:

    python3 tests/test_registry_find_115.py

Every test drives the model end-to-end (inputs through the model
to observable outputs), not just pinned constants. The hash
vectors are the libstdc++ values verified in
tools/registry_create_115.py.
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import registry_find_115 as m

PASSED = 0


def check(label, got, want):
    global PASSED
    if got != want:
        raise AssertionError("%s: got %r, want %r" % (label, got, want))
    PASSED += 1


def check_true(label, cond):
    global PASSED
    if not cond:
        raise AssertionError("%s: expected true" % label)
    PASSED += 1


# --- hash ---------------------------------------------------------------

def test_hash():
    check("hash empty", m.hash_bytes(b""), 0x553E93901E462A6E)
    check("hash Statistics", m.hash_bytes("Statistics"),
          0xD971F53C71278410)
    check("hash BasicStatistics", m.hash_bytes("BasicStatistics"),
          0x09C2C29A91E52549)
    check("hash TableFactory", m.hash_bytes("TableFactory"),
          0x5FC34B207B5C1B2E)
    check("hash id", m.hash_bytes("id"), m.hash_bytes(b"id"))


# --- trim / value_extract / parse_options --------------------------------

def test_trim():
    check("trim plain", m.trim("  abc  "), "abc")
    check("trim tabs", m.trim("\t\n a b \r\n"), "a b")
    check("trim empty", m.trim(""), "")
    check("trim all ws", m.trim("  \t\n"), "\n")


def test_value_extract():
    cur = [None]
    st, val = m.value_extract("a=1;b=2", 2, cur)
    check("extract ok", st, m.Status.ok())
    check("extract plain value", val, "1")
    check("extract plain cursor", cur[0], 3)
    cur = [None]
    st, val = m.value_extract("a=1", 2, cur)
    check("extract to end", (st.is_ok(), val, cur[0]),
          (True, "1", -1))
    cur = [None]
    st, val = m.value_extract("a={x;y};b=2", 2, cur)
    check("extract brace value", (st.is_ok(), val, cur[0]),
          (True, "x;y", 7))
    cur = [None]
    st, val = m.value_extract("a={x;y", 2, cur)
    check("extract unbalanced code", st.code, m.INVALID_ARGUMENT)
    check("extract unbalanced msg", st.msg,
          m.MSG_MISMATCHED_BRACES)
    cur = [None]
    st, val = m.value_extract("a={x}y;b=2", 2, cur)
    check("extract after-nested code", st.code, m.INVALID_ARGUMENT)
    check("extract after-nested msg", st.msg,
          m.MSG_UNEXPECTED_AFTER_NESTED)
    cur = [None]
    st, val = m.value_extract("a=", 2, cur)
    check("extract empty value", (st.is_ok(), val, cur[0]),
          (True, "", -1))
    cur = [None]
    st, val = m.value_extract("a=1", 99, cur)
    check("extract past end", (st.is_ok(), val, cur[0]),
          (True, "", -1))
    cur = [None]
    st, val = m.value_extract("a=  spaced  ;b=2", 2, cur)
    check("extract trims", (st.is_ok(), val, cur[0]),
          (True, "spaced", 12))
    # A negative start must not wrap to the tail ("b=2" for -3
    # on "a=1;b=2"), and bool/float starts alias offsets 1/2.
    for bad_start in (-3, -7, True, 2.0):
        cur = [None]
        try:
            m.value_extract("a=1;b=2", bad_start, cur)
        except ValueError:
            check("extract bad start refused", cur[0], None)
        else:
            check("extract bad start refused", "accepted", "refused")


def test_parse_options():
    mp = m.OptionsMap()
    st = m.parse_options("a=1;b=2;c=3", mp)
    check("parse ok", st, m.Status.ok())
    check("parse a", mp.find("a"), "1")
    check("parse b", mp.find("b"), "2")
    check("parse c", mp.find("c"), "3")
    mp = m.OptionsMap()
    st = m.parse_options("{a=1;b=2}", mp)
    check("parse braces ok", st.is_ok(), True)
    check("parse braces a", mp.find("a"), "1")
    check("parse braces b", mp.find("b"), "2")
    mp = m.OptionsMap()
    st = m.parse_options("{{a=1}}", mp)
    check("parse double braces", (st.is_ok(), mp.find("a")),
          (True, "1"))
    mp = m.OptionsMap()
    st = m.parse_options("a={x;y};b=2", mp)
    check("parse nested value", (st.is_ok(), mp.find("a"),
                                 mp.find("b")),
          (True, "x;y", "2"))
    mp = m.OptionsMap()
    st = m.parse_options("a=1;a=2", mp)
    check("parse duplicate overwrites", (st.is_ok(), mp.find("a")),
          (True, "2"))
    mp = m.OptionsMap()
    st = m.parse_options("a", mp)
    check("parse no delimiter code", st.code, m.INVALID_ARGUMENT)
    check("parse no delimiter msg", st.msg,
          m.MSG_MISMATCHED_PAIR)
    mp = m.OptionsMap()
    st = m.parse_options("a;b=1", mp)
    check("parse unexpected char", st.msg,
          m.MSG_UNEXPECTED_CHAR)
    mp = m.OptionsMap()
    st = m.parse_options("=1", mp)
    check("parse empty key", st.msg, m.MSG_EMPTY_KEY)
    mp = m.OptionsMap()
    st = m.parse_options("a={x", mp)
    check("parse unbalanced braces", st.msg,
          m.MSG_MISMATCHED_BRACES)


# --- options map ---------------------------------------------------------

def test_options_map():
    mp = m.OptionsMap()
    check("map empty find", mp.find("a"), None)
    mp.index("a").set("1")
    mp.index("b").set("2")
    check("map find a", mp.find("a"), "1")
    check("map len", len(mp), 2)
    # insert-if-absent: index returns the existing node.
    mp.index("a").set("9")
    check("map overwrite via index", mp.find("a"), "9")
    check("map len after dup", len(mp), 2)
    mp.erase("a")
    check("map erased", mp.find("a"), None)
    check("map len after erase", len(mp), 1)
    mp.clear()
    check("map cleared", (len(mp), mp.find("b")), (0, None))
    # Over 20 entries: the hash-bucket walk must still find
    # every key, across rehashes.
    mp = m.OptionsMap()
    for i in range(40):
        mp.index("k%02d" % i).set("v%02d" % i)
    check("map 40 len", len(mp), 40)
    check("map bucket count grew", mp.bucket_count > 1, True)
    for i in range(40):
        check("map 40 find k%02d" % i, mp.find("k%02d" % i),
              "v%02d" % i)
    mp.erase("k07")
    mp.erase("k31")
    check("map 40 after erase", (mp.find("k07"), mp.find("k31"),
                                 mp.find("k08"), len(mp)),
          (None, None, "v08", 38))
    # Erasing a node that is another bucket's before-begin must
    # not break later finds (the erase fixes bucket pointers).
    mp2 = m.OptionsMap()
    for i in range(30):
        mp2.index("e%02d" % i).set("w%02d" % i)
    for i in range(30):
        mp2.erase("e%02d" % i)
        for j in range(i + 1, 30):
            check("map erase keeps e%02d" % j,
                  mp2.find("e%02d" % j), "w%02d" % j)
    check("map erase all", len(mp2), 0)


# --- find_norm -----------------------------------------------------------

def test_find_norm():
    mp = m.OptionsMap()
    st, out = m.find_norm("", "fb", mp)
    check("norm empty name", (st.is_ok(), out), (True, "fb"))
    mp = m.OptionsMap()
    st, out = m.find_norm("default", "fb", mp)
    check("norm default name", (st.is_ok(), out), (True, "fb"))
    mp = m.OptionsMap()
    st, out = m.find_norm("plain", "fb", mp)
    check("norm no equals", (st.is_ok(), out), (True, "plain"))
    mp = m.OptionsMap()
    st, out = m.find_norm("a=1;id=foo;b=2", "fb", mp)
    check("norm id path", (st.is_ok(), out, mp.find("a"),
                           mp.find("id"), mp.find("b")),
          (True, "foo", "1", None, "2"))
    mp = m.OptionsMap()
    st, out = m.find_norm("a=1;id=default", "fb", mp)
    check("norm id is default", (st.is_ok(), out), (True, ""))
    mp = m.OptionsMap()
    st, out = m.find_norm("a=1;b=2", "fb", mp)
    check("norm no id fallback", (st.is_ok(), out, mp.find("a")),
          (True, "fb", "1"))
    mp = m.OptionsMap()
    st, out = m.find_norm("a=1;b=2", "", mp)
    check("norm no id empty fallback", (st.is_ok(), out, len(mp)),
          (True, "a=1;b=2", 0))
    mp = m.OptionsMap()
    st, out = m.find_norm("a;b=1", "fb", mp)
    check("norm parser error swallowed",
          (st.is_ok(), out, len(mp)), (True, "a;b=1", 0))


# --- resolver ------------------------------------------------------------

def test_resolver():
    check("resolver plain", m.resolver(m.NameObject("abc")), "abc")
    check("resolver empty", m.resolver(m.NameObject("")), "")
    # 0x609732b appends the full length (r13), not the '=' position.
    check("resolver braces whole", m.resolver(m.NameObject("ab=cd")),
          "{ab=cd}")
    check("resolver only key", m.resolver(m.NameObject("ab=")), "{ab=}")


def test_shared_release():
    # 0x609e96e..0x609e9a5: (1, 1) zeroes both dword counts.
    ctl = m.SharedControl("obj")
    ctl.release()
    check("release (1, 1)", (ctl.use_count, ctl.weak_count,
                             ctl.disposed, ctl.destroyed),
          (0, 0, True, True))
    ctl = m.SharedControl("obj")
    ctl.weak_count = 2
    ctl.release()
    check("release weakly held", (ctl.use_count, ctl.weak_count,
                                  ctl.disposed, ctl.destroyed),
          (0, 1, True, False))
    ctl = m.SharedControl("obj")
    ctl.use_count = (1 << 32) + 2
    ctl.release()
    check("release dword width", (ctl.use_count, ctl.disposed),
          (1, False))
    # 0x609e637 cmpb $0x0,(%rbx).
    check("status byte width", m.Status(0x100).is_ok(), True)


# --- matcher -------------------------------------------------------------

def _node(kind=0, state=0, flags=0, flag_b1=False, obj=None):
    if obj is None:
        obj = m.NodeObj(name_object=m.NameObject("n"))
    return m.TableNode("node", obj, kind=kind, state=state,
                       flags=flags, flag_b1=flag_b1)


def test_matcher():
    val = m.Value(has_value=0)
    out = [""]
    st = m.matcher(_node(), val, "n", None, out)
    check("matcher null prefix", (st.is_ok(), out[0]), (True, ""))
    out = [""]
    st = m.matcher(_node(state=4), val, "n", object(), out)
    check("matcher state 4", (st.is_ok(), out[0]), (True, ""))
    out = [""]
    st = m.matcher(_node(flags=0x2000), val, "n", object(), out)
    check("matcher 0x2000 code", st.code, m.NOT_SUPPORTED)
    check("matcher 0x2000 msg", st.msg, m.MSG_CANNOT_SERIALIZE + ": n")
    # Virtual slot 0x40 fills out directly.
    seen = []
    def virt(value, name, value_out):
        seen.append((value, name))
        return m.Status.build(4, 0, "virt", "err")
    obj = m.NodeObj(has_virtual=True, virtual_serialize=virt)
    out = [""]
    st = m.matcher(_node(obj=obj), val, "n", object(), out)
    check("matcher virtual", (st.code, st.msg, len(seen)),
          (4, "virt: err", 1))
    # Kind 0x15: resolver path, assigned unconditionally.
    obj = m.NodeObj(name_object=m.NameObject("pre=post"))
    out = [""]
    st = m.matcher(_node(kind=0x15, obj=obj), val, "n", object(), out)
    check("matcher 0x15", (st.is_ok(), out[0]), (True, "{pre=post}"))
    # Kind 0x16, flags 0x8000, field28 != 2, has_value clear:
    # delegate-name path.
    obj = m.NodeObj(name_object=m.NameObject("", "del-name"))
    out = [""]
    st = m.matcher(_node(kind=0x16, flags=0x8000, obj=obj),
                   m.Value(has_value=0, field28=1), "n",
                   object(), out)
    check("matcher 0x16 delegate", (st.is_ok(), out[0]),
          (True, "del-name"))
    # Same gate with has_value set needs +0xd8 & 0x100 too.
    obj = m.NodeObj(name_object=m.NameObject("", "del-name"))
    out = [""]
    st = m.matcher(_node(kind=0x16, flags=0x8100, obj=obj),
                   m.Value(has_value=1, field28=1), "n",
                   object(), out)
    check("matcher 0x16 delegate needs 0x100",
          (st.is_ok(), out[0]), (True, "del-name"))
    obj = m.NodeObj(name_object=m.NameObject("", "del-name"))
    out = ["keep"]
    st = m.matcher(_node(kind=0x16, flags=0x8000, obj=obj),
                   m.Value(has_value=1, field28=1), "n",
                   object(), out)
    check("matcher 0x16 delegate gated", (st.is_ok(), out[0]),
          (True, ""))
    # field28 == 2 takes the resolver path instead.
    obj = m.NodeObj(name_object=m.NameObject("k=v"))
    out = [""]
    st = m.matcher(_node(kind=0x16, flags=0x8000, obj=obj),
                   m.Value(has_value=0, field28=2), "n",
                   object(), out)
    check("matcher 0x16 field28 2 resolves",
          (st.is_ok(), out[0]), (True, "{k=v}"))
    # Kind 0x16 flag chain: one link is followed, then the
    # body runs on the linked object.
    chained = m.NameObject("a=b")
    chained.link = m.NameObject("c=d")
    obj = m.NodeObj(name_object=chained)
    out = [""]
    st = m.matcher(_node(kind=0x16, flags=0x800, obj=obj),
                   m.Value(has_value=0), "n", object(), out)
    check("matcher 0x16 chain", (st.is_ok(), out[0]),
          (True, "{c=d}"))
    # Chain exhausted: default name, or "" when 0xb1 is clear
    # and has_value is set.
    dead = m.NameObject("x")
    dead.link = None
    obj = m.NodeObj(name_object=dead)
    out = [""]
    st = m.matcher(_node(kind=0x16, flags=0x800, obj=obj),
                   m.Value(has_value=0), "n", object(), out)
    check("matcher 0x16 chain exhausted",
          (st.is_ok(), out[0]), (True, "default"))
    obj = m.NodeObj(name_object=dead)
    out = [""]
    st = m.matcher(_node(kind=0x16, flags=0x800, obj=obj),
                   m.Value(has_value=1), "n", object(), out)
    check("matcher 0x16 chain exhausted has value",
          (st.is_ok(), out[0]), (True, ""))
    obj = m.NodeObj(name_object=dead)
    out = [""]
    st = m.matcher(_node(kind=0x16, flags=0x800, flag_b1=True,
                         obj=obj),
                   m.Value(has_value=1), "n", object(), out)
    check("matcher 0x16 chain exhausted b1",
          (st.is_ok(), out[0]), (True, "default"))
    # Kind 0x16 resolver path: 0xb1 flag set -> assign even
    # without '='; clear + has_value + no '=' -> cleared.
    obj = m.NodeObj(name_object=m.NameObject("plain"))
    out = [""]
    st = m.matcher(_node(kind=0x16, flag_b1=True, obj=obj),
                   m.Value(has_value=1), "n", object(), out)
    check("matcher 0x16 b1 set", (st.is_ok(), out[0]),
          (True, "plain"))
    obj = m.NodeObj(name_object=m.NameObject("plain"))
    out = [""]
    st = m.matcher(_node(kind=0x16, obj=obj),
                   m.Value(has_value=1), "n", object(), out)
    check("matcher 0x16 needs equals", (st.is_ok(), out[0]),
          (True, ""))
    # The resolver braces the whole string, so a name with '='
    # passes the 0x60bbd5d '=' search and is assigned.
    obj = m.NodeObj(name_object=m.NameObject("k=v"))
    out = [""]
    st = m.matcher(_node(kind=0x16, obj=obj),
                   m.Value(has_value=1), "n", object(), out)
    check("matcher 0x16 resolver result keeps equals",
          (st.is_ok(), out[0]), (True, "{k=v}"))
    # The 0xb1 flag is bit 0x100 of the +0xd8 dword (0x60bbcf9,
    # 0x60bbc85): flags alone skip the '=' requirement and keep the
    # default name on an exhausted chain.
    out = [""]
    obj = m.NodeObj(name_object=m.NameObject(slot_0x60="plain"))
    m.matcher(_node(kind=0x16, flags=0x100, obj=obj),
              m.Value(has_value=1), "n", object(), out)
    check("matcher 0x16 flags 0x100 keeps plain", out[0], "plain")
    out = ["stale"]
    m.matcher(_node(kind=0x16, flags=0x900, obj=obj),
              m.Value(has_value=1), "n", object(), out)
    check("matcher 0x16 flags 0x900 null link", out[0], m.DEFAULT_NAME)
    # With has_value clear the same path assigns the result.
    obj = m.NodeObj(name_object=m.NameObject("k=v"))
    out = [""]
    st = m.matcher(_node(kind=0x16, obj=obj),
                   m.Value(has_value=0), "n", object(), out)
    check("matcher 0x16 no value assigns", (st.is_ok(), out[0]),
          (True, "{k=v}"))
    # Other kinds: serializer true -> no match; false -> code 4.
    out = [""]
    st = m.matcher(_node(kind=3), val, "n", object(), out,
                   serializer=lambda o, k, v: True)
    check("matcher serializer true", (st.is_ok(), out[0]),
          (True, ""))
    out = [""]
    st = m.matcher(_node(kind=3), val, "n", object(), out,
                   serializer=lambda o, k, v: False)
    check("matcher serializer false code", st.code,
          m.INVALID_ARGUMENT)
    check("matcher serializer false msg", st.msg,
          m.MSG_CANNOT_SERIALIZE + ": n")
    # has_value set without the 0x100 flag -> no match, and the
    # serializer is not called.
    calls = []
    out = [""]
    st = m.matcher(_node(kind=3), m.Value(has_value=1), "n",
                   object(), out,
                   serializer=lambda o, k, v: calls.append(1) or False)
    check("matcher gated serializer", (st.is_ok(), calls),
          (True, []))
    # Flag chain: 0x15 with a link that resolves, then a null
    # link is no match.
    chained = m.NameObject("a=b")
    chained.link = m.NameObject("c=d")
    obj = m.NodeObj(name_object=chained)
    out = [""]
    st = m.matcher(_node(kind=0x15, flags=0x800, obj=obj), val,
                   "n", object(), out)
    check("matcher 0x15 chain", (st.is_ok(), out[0]), (True, "{c=d}"))
    dead = m.NameObject("x")
    dead.link = None
    obj = m.NodeObj(name_object=dead)
    out = ["keep"]
    st = m.matcher(_node(kind=0x15, flags=0x800, obj=obj), val,
                   "n", object(), out)
    check("matcher 0x15 dead chain", (st.is_ok(), out[0]),
          (True, "keep"))


# --- worker / thunk / find_entry ------------------------------------------

def _delegate_with(node, prefix=""):
    entry = m.TableEntry("elem", [node])
    return m.Delegate([entry], slot_0x78_name="del",
                      slot_0x80_target=m.CANONICAL_DELEGATE,
                      slot_0x70_name="del", slot_0x90_name="other")


def test_worker():
    # A 0x15 node resolves and the pair accumulates.
    obj = m.NodeObj(name_object=m.NameObject("k=v"))
    node = m.TableNode("opt", obj, kind=0x15)
    d = _delegate_with(node)
    out = [""]
    st = m.worker(d, m.Value(), "", out)
    check("worker accumulates", (st.is_ok(), out[0]),
          (True, "opt={k=v}"))
    # A serializer failure returns at once (first match wins).
    node2 = m.TableNode("bad", m.NodeObj(), kind=3)
    d2 = m.Delegate([m.TableEntry("e", [node2])])
    st = m.worker(d2, m.Value(), "",
                  [""], serializer=lambda o, k, v: False)
    check("worker serializer error", st.code, m.INVALID_ARGUMENT)
    # Skipped nodes never match.
    skip = m.TableNode("s", m.NodeObj(), kind=3, state=4)
    skip2 = m.TableNode("s2", m.NodeObj(), kind=3, flags=0x2000)
    d3 = m.Delegate([m.TableEntry("e", [skip, skip2])])
    out = [""]
    st = m.worker(d3, m.Value(), "", out,
                  serializer=lambda o, k, v: False)
    check("worker skips", (st.is_ok(), out[0]), (True, ""))
    # Copy path: has_value + 0x100 runs the matcher on a copy
    # with +0x04 cleared (0x6097ca7, after the 1 at 0x6097bdf).
    got = []
    def virt(value, name, value_out):
        got.append(value.has_value)
        return m.Status.ok()
    obj = m.NodeObj(has_virtual=True, virtual_serialize=virt)
    node = m.TableNode("c", obj, kind=3, flags=0x100)
    d4 = m.Delegate([m.TableEntry("e", [node])])
    st = m.worker(d4, m.Value(has_value=1), "", [""])
    check("worker copy path", (st.is_ok(), got), (True, [0]))
    # 0x6097a8d..0x6097ab9 append the value's own string (";" on
    # the register path) after every pair.
    nodes = [m.TableNode(n, m.NodeObj(name_object=m.NameObject(v)),
                         kind=0x15) for n, v in (("p", "1"), ("q", "2"))]
    out = [""]
    st = m.worker(m.Delegate([m.TableEntry("e", nodes)]),
                  m.Value(name=";"), "", out)
    check("worker appends the value string", (st.is_ok(), out[0]),
          (True, "p=1;q=2;"))
    # 0x6097ef8 path: kind 0x15 + has_value + field28 != 2 +
    # 0x8000 set -> skipped; field28 == 2 -> runs.
    obj = m.NodeObj(name_object=m.NameObject("k=v"))
    node = m.TableNode("e15", obj, kind=0x15, flags=0x8000)
    d5 = m.Delegate([m.TableEntry("e", [node])])
    out = [""]
    st = m.worker(d5, m.Value(has_value=1, field28=1), "", out)
    check("worker 0x8000 skips", (st.is_ok(), out[0]), (True, ""))
    out = [""]
    st = m.worker(d5, m.Value(has_value=1, field28=2), "", out)
    check("worker field28 2 runs", (st.is_ok(), out[0]),
          (True, "e15={k=v}"))
    # No match anywhere: success, empty accumulator.
    d6 = m.Delegate([m.TableEntry("e", [])])
    out = [""]
    st = m.worker(d6, m.Value(), "", out)
    check("worker empty", (st.is_ok(), out[0]), (True, ""))


def test_find_entry():
    # Empty and default names clear the out-string and the map.
    mp = m.OptionsMap()
    mp.index("x").set("1")
    out = ["keep"]
    st, res = m.find_entry(m.Value(), None, "", out, mp)
    check("entry empty name", (st.is_ok(), res, len(mp)),
          (True, "", 0))
    mp = m.OptionsMap()
    mp.index("x").set("1")
    out = ["keep"]
    st, res = m.find_entry(m.Value(), None, "default", out, mp)
    check("entry default name", (st.is_ok(), res, len(mp)),
          (True, "", 0))
    # Null delegate: Find normal drives the result.
    mp = m.OptionsMap()
    out = [""]
    st, res = m.find_entry(m.Value(), None, "a=1;id=foo", out, mp)
    check("entry null delegate", (st.is_ok(), res, mp.find("a")),
          (True, "foo", "1"))
    # Non-canonical slot 0x80 predicate false: return, the
    # out-string keeps Find normal's result (the name itself,
    # since "plain" has no '='; the delegate name is only the
    # fallback).
    d = m.Delegate([], slot_0x78_name="del",
                   slot_0x80_target=0x1234,
                   slot_0x80_predicate=lambda s: False)
    mp = m.OptionsMap()
    out = [""]
    st, res = m.find_entry(m.Value(), d, "plain", out, mp)
    check("entry predicate false", (st.is_ok(), res),
          (True, "plain"))
    # Canonical match: the register path accumulates the
    # worker's pairs and merges them insert-if-absent. The
    # out-string must equal a delegate name (slot 0x70/0x90)
    # for the register path to run, so the delegate name here
    # is "plain".
    obj = m.NodeObj(name_object=m.NameObject("k=v"))
    node = m.TableNode("opt", obj, kind=0x15)
    d = m.Delegate([m.TableEntry("elem", [node])],
                   slot_0x78_name="del",
                   slot_0x80_target=m.CANONICAL_DELEGATE,
                   slot_0x70_name="plain", slot_0x90_name="other")
    mp = m.OptionsMap()
    mp.index("opt").set("existing")
    out = [""]
    st, res = m.find_entry(m.Value(), d, "plain", out, mp)
    check("entry register path",
          (st.is_ok(), res, mp.find("opt")),
          (True, "plain", "existing"))
    # Two pairs parse apart and merge separately.
    nodes = [m.TableNode(n, m.NodeObj(name_object=m.NameObject(v)),
                         kind=0x15) for n, v in (("p", "x=1"), ("q", "2"))]
    d = m.Delegate([m.TableEntry("e", nodes)], slot_0x78_name="del",
                   slot_0x80_target=m.CANONICAL_DELEGATE,
                   slot_0x70_name="plain")
    mp = m.OptionsMap()
    st, res = m.find_entry(m.Value(), d, "plain", [""], mp)
    check("entry merges both pairs", (mp.find("p"), mp.find("q")),
          ("x=1", "2"))
    # 0x609e658 cmpq $0x0,0x8(%r13): an empty out-string returns
    # before the canonical name compare, even for an empty name.
    d.slot_0x70_name = ""
    mp = m.OptionsMap()
    st, res = m.find_entry(m.Value(), d, "a=1;id=default", [""], mp)
    check("entry empty out-string skips register path",
          (st.is_ok(), res, mp.find("a"), mp.find("p")),
          (True, "", "1", None))
    # A worker error is swallowed: success, out-string keeps
    # Find normal's result, and nothing is merged. The
    # delegate name is "plain" so the register path runs.
    node2 = m.TableNode("bad", m.NodeObj(), kind=3)
    d2 = m.Delegate([m.TableEntry("e", [node2])],
                    slot_0x78_name="del",
                    slot_0x80_target=m.CANONICAL_DELEGATE,
                    slot_0x70_name="plain")
    mp = m.OptionsMap()
    out = [""]
    st, res = m.find_entry(m.Value(), d2, "plain", out, mp,
                           serializer=lambda o, k, v: False)
    check("entry worker error swallowed",
          (st.is_ok(), res, len(mp)), (True, "plain", 0))


def test_fallback():
    class Obj:
        def __init__(self, status):
            self._status = status

        def slot_0x48(self):
            return self._status

    st = m.fallback(None, Obj(m.Status.build(4, 0, "x", "y")), False)
    check("fallback delegate", (st.code, st.msg), (4, "x: y"))
    st = m.fallback(None, None, False)
    check("fallback null empty c", st, m.Status.ok())
    st = m.fallback(None, None, True)
    check("fallback null object", (st.code, st.msg),
          (4, m.MSG_CANNOT_CONFIGURE_NULL))
    st = m.fallback_delegate(Obj(m.Status.ok()))
    check("fallback_delegate ok", st.is_ok(), True)


def _spaced(raw):
    out = bytearray()
    for byte in raw:
        out += bytes([byte, 0xEE])
    return memoryview(bytes(out))[::2]

def test_hash_strided_view():
    for raw in (b"hello", b"hello world hello!"):
        for view in (_spaced(raw), memoryview(raw)[::-1],
                     memoryview(bytearray(raw * 2)).cast(
                         "B", (2, len(raw)))):
            try:
                m.hash_bytes(view)
            except ValueError:
                pass
            else:
                raise AssertionError("strided view hashed: %r" % (view,))
    check("contiguous view hash", m.hash_bytes(memoryview(b"hello")),
          m.hash_bytes(b"hello"))
    class Blob(bytes):
        pass
    for bad_data, bad_seed in ((list(b"hello world!"), m.HASH_SEED),
                               (Blob(b"hello"), m.HASH_SEED),
                               (b"hello", True)):
        try:
            m.hash_bytes(bad_data, bad_seed)
        except ValueError:
            pass
        else:
            raise AssertionError("aliased hash input accepted: %r" % (bad_data,))


def test_respelled_link_and_slot_unread():
    # A str-subclass key hash-equal to link/slot_0x48 is not
    # the stored field: it reads as missing on the arm that
    # reads it, and stays unread on arms that never read it.
    class Resp(str):
        pass

    def respell(obj, name):
        obj.__dict__[Resp(name)] = obj.__dict__.pop(name)
        return obj

    # Kind 0x16 chain arm: respelled link is chain-exhausted.
    chained = m.NameObject("a=b")
    chained.link = m.NameObject("c=d")
    respell(chained, "link")
    out = [""]
    st = m.matcher(_node(kind=0x16, flags=0x800,
                         obj=m.NodeObj(name_object=chained)),
                   m.Value(has_value=0), "n", object(), out)
    check("matcher 0x16 respelled link exhausted",
          (st.is_ok(), out[0]), (True, "default"))
    # Kind 0x15 chain arm: respelled link is no match.
    chained = m.NameObject("a=b")
    chained.link = m.NameObject("c=d")
    respell(chained, "link")
    out = ["keep"]
    st = m.matcher(_node(kind=0x15, flags=0x800,
                         obj=m.NodeObj(name_object=chained)),
                   m.Value(has_value=0), "n", object(), out)
    check("matcher 0x15 respelled link no match",
          (st.is_ok(), out[0]), (True, "keep"))
    # Without the chain flags the link is never read.
    chained = m.NameObject("a=b")
    chained.link = m.NameObject("c=d")
    respell(chained, "link")
    out = [""]
    st = m.matcher(_node(kind=0x16, flags=0,
                         obj=m.NodeObj(name_object=chained)),
                   m.Value(has_value=0), "n", object(), out)
    check("matcher 0x16 respelled link unread",
          (st.is_ok(), out[0]), (True, "{a=b}"))
    # Respelled slot_0x48 is not called; exact stored slot is.
    calls = []

    class Obj:
        pass

    obj = Obj()
    obj.slot_0x48 = lambda: calls.append(1) or m.Status.build(
        4, 0, "x", "y")
    respell(obj, "slot_0x48")
    st = m.delegate_impl(obj)
    check("respelled slot_0x48 not called",
          (st.is_ok(), calls), (True, []))
    obj = Obj()
    obj.slot_0x48 = lambda: m.Status.build(4, 0, "x", "y")
    st = m.delegate_impl(obj)
    check("exact slot_0x48 called", (st.code, st.msg), (4, "x: y"))


def test_rehash_relinks_by_prepending():
    # 0x609ee13..0x609ee93: walk the old list; a node opening a new
    # bucket goes to the list head, any other goes right after its
    # bucket's before-begin node.
    def build(hashes):
        mp = m.OptionsMap()
        prev = None
        for i, h in enumerate(hashes):
            node = m.MapNode("k%d" % i)
            node.hash = h
            if prev is None:
                mp.first = node
            else:
                prev.next = node
            prev = node
        mp.element_count = len(hashes)
        mp._rehash()
        return mp

    # Four nodes -> 5 buckets, all distinct: plain reversal.
    mp = build([0, 1, 2, 3])
    check("rehash bucket count", mp.bucket_count, 5)
    check("rehash distinct buckets reverse the list",
          [k for k, _v in mp.items()], ["k3", "k2", "k1", "k0"])
    # Buckets 1,2,1,2: k0 | k1 k0 | k1 k2 k0 | k3 k1 k2 k0.
    mp = build([1, 2, 6, 7])
    check("rehash colliding buckets prepend in the bucket",
          [k for k, _v in mp.items()], ["k3", "k1", "k2", "k0"])
    check_true("rehash head bucket holds the sentinel",
               mp.buckets[2] is mp.SENTINEL)
    check("rehash later bucket holds its predecessor",
          mp.buckets[1].key, "k1")


def test_find_entry_slot_names_are_c_strings():
    # 0x609e675 / 0x609e6a8: strlen measures the slot 0x70 / 0x90 names.
    def run(slot70, slot90):
        node = m.TableNode("opt", m.NodeObj(
            name_object=m.NameObject(slot_0x60="v")), kind=0x15)
        d = m.Delegate([m.TableEntry("e", [node])],
                       slot_0x80_target=m.CANONICAL_DELEGATE,
                       slot_0x70_name=slot70, slot_0x90_name=slot90)
        mp = m.OptionsMap()
        m.find_entry(m.Value(), d, "plain", [""], mp)
        return mp.items()

    check("slot 0x70 name stops at NUL",
          run("plain\0tail", "other"), [("opt", "v")])
    check("slot 0x90 name stops at NUL",
          run("other", "plain\0tail"), [("opt", "v")])
    check("null slot 0x90 name is no match", run("other", None), [])


def test_worker_null_element_prefix():
    # 0x6097792 loads *(element+0x20) as the matcher's r8; null is no
    # match (0x60bb9cb), an empty string is still a prefix.
    for name, want in ((None, ""), ("", "opt=v;")):
        node = m.TableNode("opt", m.NodeObj(
            name_object=m.NameObject(slot_0x60="v")), kind=0x15)
        out = [""]
        status = m.worker(m.Delegate([m.TableEntry(name, [node])]),
                          m.Value(name=";"), "", out)
        check("element prefix %r" % (name,),
              (status.is_ok(), out[0]), (True, want))


def test_chain_exhausted_uses_the_given_default_name():
    # 0x60bbc99 assigns the global at 0x6508980, the one Find entry
    # compares the name against (0x609e567).
    obj = m.NameObject()
    obj.link = None
    node = m.TableNode("opt", m.NodeObj(name_object=obj), kind=0x16,
                       flags=0x200)
    d = m.Delegate([m.TableEntry("e", [node])],
                   slot_0x80_target=m.CANONICAL_DELEGATE,
                   slot_0x70_name="plain")
    mp = m.OptionsMap()
    m.find_entry(m.Value(), d, "plain", [""], mp, default_name="dflt")
    check("null link yields the global default name",
          mp.items(), [("opt", "dflt")])


def main():
    test_rehash_relinks_by_prepending()
    test_find_entry_slot_names_are_c_strings()
    test_worker_null_element_prefix()
    test_chain_exhausted_uses_the_given_default_name()
    test_hash()
    test_hash_strided_view()
    test_trim()
    test_value_extract()
    test_parse_options()
    test_options_map()
    test_find_norm()
    test_resolver()
    test_shared_release()
    test_matcher()
    test_worker()
    test_find_entry()
    test_fallback()
    test_respelled_link_and_slot_unread()
    test_zero_pointer_qwords()
    print("ALL %d CHECKS PASSED" % PASSED)


def test_zero_pointer_qwords():
    for z in (0, 1 << 64):
        vz = m.Value(0, 0, "n", 0, 0, 0, 0, z)
        vzc = vz.copy()
        check("Value.copy zero shared %r" % (z,), vzc.shared, None)
        vz.destroy()
        tn = m.TableNode("k", m.NodeObj(), kind=0, state=0, flags=0)
        out_v = ["keep"]
        check("matcher zero prefix %r" % (z,),
              m.matcher(tn, vzc, "k", z, out_v).is_ok() and out_v[0] == "keep", True)
        no15 = m.NameObject(slot_0x60="v")
        no15.link = z
        tn15 = m.TableNode("k", m.NodeObj(name_object=no15), kind=0x15, flags=0x200)
        out15 = ["keep"]
        check("matcher kind 0x15 zero link %r" % (z,),
              m.matcher(tn15, vzc, "k", "p", out15).is_ok() and out15[0] == "keep", True)
        no16 = m.NameObject(slot_0x60="v")
        no16.link = z
        tn16 = m.TableNode("k", m.NodeObj(name_object=no16), kind=0x16, flags=0x200)
        out16 = ["keep"]
        m.matcher(tn16, vzc, "k", "p", out16, default_name="DEF")
        check("matcher kind 0x16 zero link %r" % (z,), out16[0], "DEF")
        om = m.OptionsMap()
        st_fe, res_fe = m.find_entry(vzc, z, "abc", [""], om)
        check("find_entry zero delegate %r" % (z,), (st_fe.is_ok(), res_fe), (True, "abc"))
        check("fallback zero delegate %r c_has_0x18=True" % (z,),
              m.fallback(None, z, True).code, m.INVALID_ARGUMENT)
        check("delegate_impl zero obj %r" % (z,), m.delegate_impl(z).is_ok(), True)
        d_slot = m.Delegate()
        d_slot.slot_0x48 = z
        check("delegate_impl zero slot_0x48 %r" % (z,), m.delegate_impl(d_slot).is_ok(), True)
    check("bool False is not null qword", m._is_null_qword(False), False)


if __name__ == "__main__":
    main()
