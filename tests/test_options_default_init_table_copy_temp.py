"""Standalone checks: table_copy must not silently ignore a temp.

Run directly: python3 tests/test_options_default_init_table_copy_temp.py
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import options_default_init_115 as model

CHECKS = [0]


def check(name, cond):
    CHECKS[0] += 1
    if not cond:
        raise AssertionError("check failed: %s" % name)
    print("ok %d: %s" % (CHECKS[0], name))


def main():
    default = model.table_copy()
    check("default temp copy still works", default[0x00] == ("ptr", "vtable64d39b8"))
    check("explicit None is the default temp", model.table_copy(None) == default)
    for bad in ({}, {"bogus": 1}, [], 0, False, "temp"):
        try:
            model.table_copy(temp=bad)
        except ValueError:
            check("non-default temp %r refused" % (bad,), True)
        else:
            check("non-default temp %r refused" % (bad,), False)
    print("all %d checks passed" % CHECKS[0])


if __name__ == "__main__":
    main()
