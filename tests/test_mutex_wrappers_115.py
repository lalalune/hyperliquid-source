"""Model tests for the node #115 mutex lock/unlock wrappers.

Run with plain python3 (no pytest needed):
    python3 tests/test_mutex_wrappers_115.py
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from mutex_wrappers_115 import (  # noqa: E402
    ACCEPTED_RESULTS, ERROR_FORMAT, OPS, lock, lock_via_stub, unlock,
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

    # An int subclass must not invent the pointer value through an
    # __and__ override: the real qword decides null vs non-null.
    class _Invented(int):
        def __new__(cls, real, invented):
            obj = int.__new__(cls, real)
            obj.invented = invented
            return obj
        def __and__(self, mask):
            return self.invented
    check("int-subclass nonzero mutex ok",
          lock(_Invented(0x1000, 0), 0) == ("ok", []))
    for bad_mutex in (_Invented(0, 1), _Invented(1 << 64, 1)):
        try:
            lock(bad_mutex, 0)
            check("int-subclass null mutex refused", False)
        except ValueError:
            check("int-subclass null mutex refused", True)

    # The op word and error text are exact strings, and the
    # pinned OPS table is read-only.
    class LyingOp(str):
        def __eq__(self, other):
            return True
        def __hash__(self):
            return hash("lock")
        def __str__(self):
            return "invented"

    class LyingText(str):
        def __str__(self):
            return "invented"

    from mutex_wrappers_115 import run_wrapper
    for fn, name in (
            (lambda: run_wrapper(["lock"], "m", 1, "oops"),
             "unhashable op refused"),
            (lambda: run_wrapper(LyingOp("lock"), "m", 1, "oops"),
             "lying op subclass refused"),
            (lambda: run_wrapper("lock", "m", 1, 5),
             "non-string error_text refused on fatal path"),
            (lambda: lock("m", 0, None),
             "non-string error_text refused on ok path"),
            (lambda: lock("m", 1, LyingText("oops")),
             "lying error_text subclass refused")):
        try:
            fn()
            check(name, False)
        except ValueError:
            check(name, True)
    try:
        OPS["lock"] = "0x0"
        check("OPS table is read-only", False)
    except TypeError:
        check("OPS table is read-only", True)
    check("OPS addresses unchanged",
          OPS == {"lock": "0x60d5230", "unlock": "0x60d52f0"})
    check("exact op/text unchanged",
          lock("m", 1, "oops")[1][1] == "fprintf:pthread lock: oops\n")

    # error_text spells the C strerror slice printed with %s: an
    # embedded NUL ends the native string early, and a lone
    # surrogate has no UTF-8 byte spelling, so both refuse on
    # the fatal and the accepted path alike.
    for bad_text in ("oops\x00hidden", "bad\ud800"):
        for fn, name in (
                (lambda t=bad_text: lock("m", 1, t),
                 "unspellable error_text %r refused fatal" % bad_text),
                (lambda t=bad_text: unlock("m", 0, t),
                 "unspellable error_text %r refused ok" % bad_text)):
            try:
                fn()
                check(name, False)
            except ValueError:
                check(name, True)
    check("utf-8 error_text unchanged",
          lock("m", 1, "caf\u00e9")[1][1]
          == "fprintf:pthread lock: caf\u00e9\n")

    # A strerror message is one printable line (the format
    # supplies the trailing newline): embedded newline/CR
    # would forge extra report lines, and other C0/DEL
    # controls are not strerror text, on either path.
    for bad_text in ("oops\npthread unlock: forged",
                     "oops\rforged", "oops\x1b[31mred",
                     "oops\tindent", "oops\x7f"):
        for fn, name in (
                (lambda t=bad_text: lock("m", 1, t),
                 "control error_text %r refused fatal" % bad_text),
                (lambda t=bad_text: unlock("m", 0, t),
                 "control error_text %r refused ok" % bad_text),
                (lambda t=bad_text: lock_via_stub("m", 1, t),
                 "control error_text %r refused stub" % bad_text)):
            try:
                fn()
                check(name, False)
            except ValueError:
                check(name, True)
    check("printable error_text unchanged",
          lock("m", 1, "Resource busy (16)")[1][1]
          == "fprintf:pthread lock: Resource busy (16)\n")

    # A non-integer number cannot spell the qword mutex
    # pointer: zero spellings must not slip past the null
    # guard as opaque tokens, on any wrapper.
    from decimal import Decimal
    from fractions import Fraction
    for bad_mutex in (0.0, 1.5, 0j, Decimal(0), Fraction(0, 1)):
        for fn in (lock, unlock, lock_via_stub):
            try:
                fn(bad_mutex, 0)
                check("non-integer mutex %r refused" % (bad_mutex,),
                      False)
            except ValueError:
                check("non-integer mutex %r refused" % (bad_mutex,),
                      True)
    check("opaque/integer mutex unchanged",
          lock("m", 0) == ("ok", [])
          and lock(0x1000, 0) == ("ok", []))

    print("ALL MODEL TESTS PASSED (%d checks)" % len(CHECKS))


if __name__ == "__main__":
    main()
