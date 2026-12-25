#!/usr/bin/env python3
"""Exact-shape tests for toff() in tools/node115_lockwait_caller_1site_resolver_noloader_dead_duff_q50x18.py.

A bool/float virtual address must be rejected instead of silently
producing a bool/float file offset.
"""
import importlib.util
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))
_spec = importlib.util.spec_from_file_location(
    "node115_lockwait_caller_1site_resolver_noloader_dead_duff_q50x18", os.path.join(ROOT, "tools", "node115_lockwait_caller_1site_resolver_noloader_dead_duff_q50x18.py"))
_mod = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_mod)

FAIL = 0


def check(name, ok):
    global FAIL
    print(("PASS " if ok else "FAIL ") + name)
    if not ok:
        FAIL += 1


check("exact int va maps to file offset", _mod.toff(0x2000) == 0x1000)
for bad in (True, False, 8192.0, "8192", None, [8192]):
    try:
        _mod.toff(bad)
    except TypeError:
        check("rejects %r" % (bad,), True)
    else:
        check("rejects %r" % (bad,), False)

print("ALL TESTS PASSED" if FAIL == 0 else "%d FAILURES" % FAIL)
sys.exit(1 if FAIL else 0)
