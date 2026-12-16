"""Model tests for the node #115 mutex lock/unlock wrappers.

Run with plain python3 (no pytest needed):
    python3 tests/test_mutex_wrappers_115.py
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from mutex_wrappers_115 import (  # noqa: E402
    ACCEPTED_RESULTS, ERROR_FORMAT, lock, lock_via_stub, run_wrapper, unlock,
)

CHECKS = []


def check(name, condition):
    CHECKS.append((name, bool(condition)))
    if not condition:
        raise AssertionError("failed: %s" % name)


def main():
    for code in (0, 16, 110):
        check("lock accepts %d" % code, lock("m", code) == ("ok", []))
        check("unlock accepts %d" % code, unlock("m", code) == ("ok", []))
        check("stub accepts %d" % code,
              lock_via_stub("m", code) == ("ok", []))
    for code in (1, 2, 22, 35, 111, 255, -1):
        status, events = lock("m", code, "oops")
        check("lock rejects %d" % code, status == "fatal")
        check("lock fatal order %d" % code, events == [
            "build_error_string:%d" % code,
            "fprintf:" + ERROR_FORMAT % ("lock", "oops"),
            "dispose",
            "abort",
        ])
        status, events = unlock("m", code, "oops")
        check("unlock rejects %d" % code, status == "fatal")
        check("unlock fatal op word %d" % code,
              events[1] == "fprintf:" + ERROR_FORMAT % ("unlock", "oops"))
        check("stub matches lock %d" % code,
              lock_via_stub("m", code, "oops") == lock("m", code, "oops"))
    check("accepted set is exactly 0, 16, 110",
          ACCEPTED_RESULTS == frozenset((0, 16, 110)))
    check("format string", ERROR_FORMAT == "pthread %s: %s\n")
    for fn in (lock, unlock, lock_via_stub):
        try:
            fn(None, 0)
            check("null mutex raises", False)
        except ValueError:
            check("null mutex raises", True)
    # The wrappers test the pthread result at dword width
    # (test $0xffffffef,%eax / cmp $0x6e,%eax), so only the low
    # 32 bits of the result code are ever observed.
    for code in (2 ** 32, 2 ** 32 + 16, 2 ** 32 + 110, -(2 ** 32)):
        check("lock accepts dword %d" % code, lock("m", code) == ("ok", []))
        check("unlock accepts dword %d" % code,
              unlock("m", code) == ("ok", []))
        check("stub accepts dword %d" % code,
              lock_via_stub("m", code) == ("ok", []))
    status, events = lock("m", 2 ** 32 + 1, "oops")
    check("lock fatal dword wraps to 1", status == "fatal" and
          events[0] == "build_error_string:1")
    status, events = unlock("m", 2 ** 31, "oops")
    check("unlock fatal dword is signed", status == "fatal" and
          events[0] == "build_error_string:-2147483648")
    # Native-width pointer/result spellings: qword-zero mutex is
    # the null pointer, and bool results do not alias 0/1.
    for bad_mutex in (0, 1 << 64, True):
        try:
            lock(bad_mutex, 0)
            check("null/bool mutex %r refused" % (bad_mutex,), False)
        except ValueError:
            check("null/bool mutex %r refused" % (bad_mutex,), True)
    for bad_result in (False, True):
        try:
            lock("m", bad_result)
            check("bool result %r refused" % (bad_result,), False)
        except ValueError:
            check("bool result %r refused" % (bad_result,), True)
    check("nonzero pointer spelling ok", lock(0x1000, 0) == ("ok", []))

    # Op/mutex/error-text spellings are read exactly: a str
    # subclass aliasing "lock", an int subclass whose __and__
    # makes a zero mutex read nonzero, and a str-subclass report
    # text all refuse instead of bypassing the guards.
    class EvilStr(str):
        def __eq__(self, other):
            return True

        def __hash__(self):
            return hash("lock")

    class EvilAnd(int):
        def __and__(self, other):
            return 1

    class SubInt(int):
        pass

    for bad_op in (EvilStr("unlockx"),):
        try:
            run_wrapper(bad_op, "m", 0)
            check("subclass op refused", False)
        except ValueError:
            check("subclass op refused", True)
    for bad_mutex in (EvilAnd(0), SubInt(0x1000)):
        try:
            lock(bad_mutex, 0)
            check("subclass mutex %r refused" % (bad_mutex,), False)
        except ValueError:
            check("subclass mutex %r refused" % (bad_mutex,), True)
    try:
        lock("m", 1, EvilStr("oops"))
        check("subclass error_text refused", False)
    except ValueError:
        check("subclass error_text refused", True)
    check("exact fatal text still ok",
          lock("m", 1, "oops")[0] == "fatal")

    print("ALL MODEL TESTS PASSED (%d checks)" % len(CHECKS))


if __name__ == "__main__":
    main()
