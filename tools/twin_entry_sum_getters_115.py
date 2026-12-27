"""Node #115 twin entry-sum getters 0x5eec290 / 0x5eec300 with leaf 0x5dd3570.

RE-001 work item. Both getters walk the same 16-byte entry range of the
sub-object at [outer + 0x788] + 0x30:

    begin = [sub + 0xb18], end = [sub + 0xb20]

For every entry, E = [entry] (first qword) and F = [E] (first qword of E).
The leaf returns [F + 0x10] + 62 (64-bit wrapping).

Getter A (0x5eec290) sums the leaf result per entry.
Getter B (0x5eec300) calls the same leaf per entry, DISCARDS its return,
and instead sums [E + 0x50] per entry. The discarded call is real: it is
present in the disassembly of B, and B's result does not depend on the
leaf field at all. Both getters store the total into *out and return 1
unconditionally; neither checks any pointer for null, and an empty range
sums to 0. All arithmetic wraps modulo 2**64.

The model takes plain data: an entry is a dict {"f10": int, "e50": int}
where f10 stands for [F + 0x10] and e50 for [E + 0x50]. Missing keys raise
KeyError, mirroring the native code's unchecked dereferences.
"""
import os
import sys

MASK = (1 << 64) - 1


def _exact_qword(value, name):
    # Entry fields are qwords read exactly: bool and non-integer
    # spellings refuse instead of aliasing a qword value.
    if type(value) is not int:
        raise ValueError("%s is not an exact integer: %r" % (name, value))
    return value & MASK


def _exact_entries(entries):
    # The entry range is the documented list of entry dicts. A
    # dict or string range walks its keys or characters into
    # the entry read and crashes raw, a list entry crashes raw
    # on its field read, and dict/list subclasses spell the
    # reads they yield; a missing field keeps its KeyError,
    # mirroring a fault on a record the model was not handed.
    if type(entries) is not list:
        raise ValueError("entries must be an exact list")
    return entries


def _exact_entry(entry):
    # An entry is the documented {"f10", "e50"} record: a
    # foreign key (or a str-subclass spelling of a field)
    # hides beside the shape the getters walk, so the sum
    # would run over a record that is not the modelled
    # entry. Only the key set is pinned here; a field the
    # running getter never reads (e50 in getter A) stays
    # unread, and a missing read field keeps its KeyError.
    if type(entry) is not dict or any(
            type(key) is not str for key in entry) or not (
            set(entry) <= {"f10", "e50"}):
        raise ValueError("entry must be an exact dict")
    return entry


def _exact_dict(value, what, allowed):
    if type(value) is not dict or any(
            type(key) is not str for key in value) or not (
            set(value) <= allowed):
        raise ValueError("%s must be an exact dict" % what)
    return value


def leaf_value(f10):
    """Leaf 0x5dd3570: [F + 0x10] + 62, 64-bit wrapping."""
    return (_exact_qword(f10, "f10") + 62) & MASK


def getter_a(entries):
    """Getter 0x5eec290: sum of leaf results over the entry range."""
    total = 0
    for entry in _exact_entries(entries):
        total = (total + leaf_value(_exact_entry(entry)["f10"])) & MASK
    return total


def getter_b(entries):
    """Getter 0x5eec300: sum of [E + 0x50]; the leaf call's result is discarded."""
    total = 0
    for entry in _exact_entries(entries):
        _exact_entry(entry)
        leaf_value(entry["f10"])  # called, return discarded, exactly as in the binary
        total = (total + _exact_qword(entry["e50"], "e50")) & MASK
    return total


def run_getter(getter, outer):
    """(outer, out) shape: outer["member788"]["sub30"]["entries"]; returns (1, total)."""
    entries = _exact_dict(_exact_dict(_exact_dict(
        outer, "outer", {"member788"})["member788"], "member",
        {"sub30"})["sub30"], "sub-object", {"entries"})["entries"]
    # The getter is one of the two modelled callables: any
    # other callable fabricates a total neither modelled
    # getter computes, and a non-callable crashes raw where
    # the walk calls it. It is checked at the call site,
    # after the entry range is read.
    if getter is not getter_a and getter is not getter_b:
        raise ValueError("getter must be getter_a or getter_b")
    return 1, getter(entries)


if __name__ == "__main__":
    try:
        assert run_getter(getter_a, {"member788": {"sub30": {"entries": []}}}) == (1, 0)
        assert run_getter(getter_b, {"member788": {"sub30": {"entries": []}}}) == (1, 0)
        print("twin_entry_sum_getters_115 smoke OK")
    except BrokenPipeError:
        # Downstream closed the pipe (e.g. `| head`): point
        # stdout at /dev/null so the shutdown flush cannot
        # raise again, then exit 141 (128 + SIGPIPE) with
        # no traceback. Output was truncated, so this is
        # not success (0), but it is not a crash either.
        try:
            _devnull_fd = os.open(os.devnull, os.O_WRONLY)
            os.dup2(_devnull_fd, sys.stdout.fileno())
        except OSError:
            pass
        raise SystemExit(141)
