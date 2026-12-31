"""Python model of the node #115 mutex lock/unlock wrappers
(0x60d5230 / 0x60d52f0) and the lock stub (0x606ca00).

The wrappers take one argument, the mutex pointer, pass it
unchanged to pthread_mutex_lock / pthread_mutex_unlock, and
accept result codes 0, 16, or 110 (the rule in the binary is
``(result & ~0x10) == 0`` or ``result == 110``, tested at dword
width: ``test $0xffffffef,%eax`` then ``cmp $0x6e,%eax``, so only
the low 32 bits of the pthread result are ever observed, and the
fatal path forwards that signed 32-bit value in esi). Any other
result takes the fatal path, in order: build an error string
from the result code, report ``pthread <op>: <error>`` to the
report stream, dispose the temp string, and abort (never
returns). The model raises on a null mutex pointer; the
binary itself checks nothing before the pthread call, so that
guard is model-side and stated openly.
"""

from numbers import Number
from types import MappingProxyType

ACCEPTED_RESULTS = frozenset((0, 16, 110))
MASK32 = (1 << 32) - 1
ERROR_FORMAT = "pthread %s: %s\n"
# The pinned wrapper table is read-only: a mutable dict let any
# importer rewrite which ops exist (or their addresses) before a
# later wrapper call read it.
OPS = MappingProxyType({
    "lock": "0x60d5230",
    "unlock": "0x60d52f0",
})
LOCK_STUB = "0x606ca00"


def run_wrapper(op, mutex, result, error_text):
    """Return (status, events) for one wrapper invocation.

    status is "ok" for an accepted result and "fatal" otherwise.
    events lists the observable steps in order; on the fatal
    path the final event is "abort", after which nothing runs.
    """
    # Exact op word only: an unhashable op crashed with TypeError
    # instead of the model's ValueError, and a str subclass whose
    # __eq__/__hash__ match "lock" while __str__ prints something
    # else would report a fatal path for an op that never ran.
    # ACCEPTED_RESULTS/MASK32/ERROR_FORMAT are pinned by the
    # wrapper bodies: a rebound accepted set turned a fatal
    # pthread result into "ok" and skipped the abort path.
    if globals().get("ACCEPTED_RESULTS") != frozenset((0, 16, 110)) or \
            globals().get("MASK32") != (1 << 32) - 1 or \
            globals().get("ERROR_FORMAT") != "pthread %s: %s\n":
        raise ValueError("mutex wrapper constants are not the pinned values")
    if type(op) is not str or op not in OPS:
        # Static refusal: formatting the rejected op with %r
        # invoked its __repr__, so a raising repr replaced this
        # ValueError with its own exception (and any repr side
        # effect ran on the refusal path itself).
        raise ValueError("unknown op")
    # The error text is the strerror slice the fatal path prints:
    # a non-string (or lying str subclass) must refuse before any
    # event is built, not format into a report the binary's
    # fprintf never produced.
    if type(error_text) is not str:
        raise ValueError("error_text must be an exact string")
    # It spells a C strerror byte string printed with %s: an
    # embedded NUL would end the native string before the tail
    # the model reports, and a lone surrogate has no UTF-8 byte
    # spelling at all, so neither can be the printed slice.
    # A strerror message is also a single printable line: an
    # embedded newline/CR would forge extra report lines (the
    # format already supplies the one trailing newline), and
    # other C0/DEL controls (ESC, tab, ...) are not strerror
    # text either, so refuse them on both paths alike.
    if "\x00" in error_text:
        raise ValueError("error_text must not contain a NUL byte")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in error_text):
        raise ValueError("error_text must not contain control "
                         "characters")
    try:
        error_text.encode()
    except UnicodeEncodeError:
        raise ValueError("error_text must be UTF-8 encodable")
    # The mutex argument is a pointer: None and any qword-zero
    # spelling are the null pointer; opaque tokens pass through.
    if isinstance(mutex, bool):
        raise ValueError("mutex pointer must not be a bool")
    # A non-integer number cannot spell the qword pointer:
    # 0.0/0j/Decimal(0)/Fraction(0) slipped past the null guard
    # below as opaque tokens, and 1.5 is no pointer either.
    # Opaque non-numeric tokens and integer spellings pass on.
    if isinstance(mutex, Number) and not isinstance(mutex, int):
        raise ValueError("mutex pointer must not be a "
                         "non-integer number")
    # Read the qword through int.__and__ so an int subclass cannot
    # invent a null (or non-null) pointer through an __and__ override.
    if mutex is None or (isinstance(mutex, int)
                         and int.__and__(mutex, (1 << 64) - 1) == 0):
        raise ValueError("null mutex pointer")
    # The pthread result is tested at dword width; a bool result
    # must not alias the accepted 0 / fatal 1 codes.
    if type(result) is not int:
        raise ValueError("result must be an exact integer")
    result &= MASK32
    if result >= 1 << 31:
        result -= 1 << 32
    if result in ACCEPTED_RESULTS:
        return "ok", []
    return "fatal", [
        "build_error_string:%d" % result,
        "fprintf:" + ERROR_FORMAT % (op, error_text),
        "dispose",
        "abort",
    ]


def lock(mutex, result, error_text=""):
    """The lock wrapper at 0x60d5230."""
    return run_wrapper("lock", mutex, result, error_text)


def unlock(mutex, result, error_text=""):
    """The unlock wrapper at 0x60d52f0."""
    return run_wrapper("unlock", mutex, result, error_text)


def lock_via_stub(mutex, result, error_text=""):
    """The lock stub at 0x606ca00: a tail jump to the lock
    wrapper, so its outcome is exactly the lock outcome."""
    return lock(mutex, result, error_text)
