"""Model tests for the node #115 mutex lock/unlock wrappers.

Run with plain python3 (no pytest needed):
    python3 tests/test_mutex_wrappers_115.py
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from mutex_wrappers_115 import (  # noqa: E402
    ACCEPTED_RESULTS, ERROR_FORMAT, lock, lock_via_stub, unlock,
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
    # An int subclass must not control the qword mask: masking a
    # null mutex to nonzero would bypass the null guard, and
    # masking a live mutex to zero would fake a null pointer.
    # A float spelling (0.0) is not a pointer either.
    class MaskToOne(int):
        def __and__(self, other):
            return 1

    class MaskToZero(int):
        def __and__(self, other):
            return 0

    for fn in (lock, unlock, lock_via_stub):
        for bad_mutex in (MaskToOne(0), MaskToOne(1 << 64),
                          MaskToZero(0x1000), 0.0, 4096.0):
            try:
                fn(bad_mutex, 0)
                check("subclass/float mutex %r refused" % (bad_mutex,),
                      False)
            except ValueError:
                check("subclass/float mutex %r refused" % (bad_mutex,),
                      True)
        check("exact nonzero mutex ok", fn(0x1000, 0) == ("ok", []))
        check("opaque mutex token ok", fn("m", 0) == ("ok", []))

    print("ALL MODEL TESTS PASSED (%d checks)" % len(CHECKS))


if __name__ == "__main__":
    main()
