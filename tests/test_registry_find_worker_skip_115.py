#!/usr/bin/env python3
"""Worker 0x6097630: the +0x04-set skip arm (node #115).

With the value's +0x04 byte set (0x6097747 / 0x6097772 jne 0x60976e0)
and flags bit 0x100 clear (0x60976e0), only kinds 0x15/0x16 go on to
0x6097ef8 (0x60976ef..0x60976f5 jbe). Every other kind falls through to
0x60976fb, which steps to the next node without calling the matcher
0x60bb9a0, so the node's virtual slot 0x40 (0x60bba1b) never runs.

    python3 tests/test_registry_find_worker_skip_115.py
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import registry_find_115 as m  # noqa: E402

PASSED = 0


def check(label, got, want):
    global PASSED
    if got != want:
        raise AssertionError("%s: got %r, want %r" % (label, got, want))
    PASSED += 1


def virtual_node(name, calls, kind=3, flags=0, status=None):
    def slot_0x40(value, full_name, value_out):
        calls.append((full_name, value.has_value))
        value_out[0] = "42"
        return status or m.Status.ok()
    return m.TableNode(name, m.NodeObj(has_virtual=True,
                                       virtual_serialize=slot_0x40),
                       kind=kind, flags=flags)


def run(nodes, value):
    out = [""]
    status = m.worker(m.Delegate([m.TableEntry("e", nodes)]), value, "", out)
    return status, out[0]


def test_skip_arm():
    for kind in (0, 3, 0x14, 0x17):
        calls = []
        st, out = run([virtual_node("opt", calls, kind)],
                      m.Value(has_value=1, name=";"))
        check("kind %#x skipped" % kind, (st.is_ok(), out, calls),
              (True, "", []))


def test_skipped_error_does_not_stop_the_walk():
    calls = []
    boom = m.Status.build(m.INVALID_ARGUMENT, 0, "boom")
    st, out = run([virtual_node("bad", calls, status=boom),
                   virtual_node("good", calls, flags=0x100)],
                  m.Value(has_value=1, name=";"))
    check("walk continues", (st.is_ok(), out, calls),
          (True, "good=42;", [("good", 0)]))


def test_neighbouring_arms_still_run():
    # +0x04 clear (0x6097778), 0x100 set (0x6097bd8, on a copy with
    # +0x04 cleared) and kinds 0x15/0x16 (0x6097ef8) reach the matcher.
    for has_value, kind, flags, seen in (
            (0, 3, 0, 0), (1, 3, 0x100, 0),
            (1, 0x15, 0, 1), (1, 0x16, 0, 1)):
        calls = []
        st, out = run([virtual_node("opt", calls, kind, flags)],
                      m.Value(has_value=has_value, name=";"))
        check("arm %r" % ((has_value, kind, flags),),
              (st.is_ok(), out, calls),
              (True, "opt=42;", [("opt", seen)]))


def test_find_entry_merges_nothing():
    calls = []
    d = m.Delegate([m.TableEntry("e", [virtual_node("opt", calls)])],
                   slot_0x78_name="del",
                   slot_0x80_target=m.CANONICAL_DELEGATE,
                   slot_0x70_name="plain")
    mp = m.OptionsMap()
    st, res = m.find_entry(m.Value(has_value=1), d, "plain", [""], mp)
    check("entry leaves the map empty",
          (st.is_ok(), res, mp.items(), calls), (True, "plain", [], []))


if __name__ == "__main__":
    test_skip_arm()
    test_skipped_error_does_not_stop_the_walk()
    test_neighbouring_arms_still_run()
    test_find_entry_merges_nothing()
    print("ALL %d CHECKS PASSED" % PASSED)
