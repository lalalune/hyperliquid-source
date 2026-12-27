"""Node #115 blob-file report getter 0x5ef0670 with leaf 0x5dd3570.

RE-001 work item. The getter walks the same 16-byte entry range of the
sub-object at [outer + 0x788] + 0x30 that the twin entry-sum getters of
#2307 walk:

    begin = [sub + 0xb18], end = [sub + 0xb20]

For every entry, E = [entry] (first qword) and F = [E] (first qword of E).
The leaf at 0x5dd3570 returns [F + 0x10] + 62 (64-bit wrapping).

Per entry the reporter accumulates two wrapping 64-bit sums:

    leaf_sum  += leaf(F)        (the "total size of blob files")
    other_sum += [E + 0x50]     (the "total size of garbage in blob files")

The entry's second qword is never read. The report count is
(end - begin) >> 4 (arithmetic shift; for a well-formed range this is the
entry count). The amplification ratio is an IEEE double:

    ratio = 0.0                                  if other_sum >= leaf_sum (unsigned)
    ratio = leaf_sum / (leaf_sum - other_sum)    otherwise

computed with the unsigned-to-double conversion the binary uses (the
cvtsi2sd + correction paths at 0x5ef06f2..0x5ef0714 and 0x5ef0980..0x5ef09c5),
so a difference with the high bit set still converts as unsigned.

The report is built with an ostringstream and appended into *out via
basic_string::_M_append (0x5ef0887), preceded by the max_size() guard at
0x5ef086d..0x5ef087e (0x3fffffffffffffff - out->size() < str.size() ->
__throw_length_error); the function returns 1 unconditionally and checks
nothing for null. On the normal (stream-good) path a trailing newline is
appended via put('\\n') at 0x5ef0970. The four label strings are rodata
literals pinned in the packet (0x43e666, 0x4437b1, 0x957348, 0x95d978).
The ratio is formatted with the default ostream double format (6
significant digits, %g style).
The remaining register/stack arguments of the getter's uniform signature
are saved but never read on the normal path; only (outer, out) matter.

The model takes plain data: an entry is a dict {"f10": int, "e50": int}
where f10 stands for [F + 0x10] and e50 for [E + 0x50]. Missing keys raise
KeyError, mirroring the native code's unchecked dereferences.
"""
import os
import sys

MASK = (1 << 64) - 1
MAX_STRING_SIZE = 0x3FFFFFFFFFFFFFFF  # movabs $0x3fffffffffffffff,%rax (0x5ef086d)


def _exact(value, name):
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value & MASK


def _field(mapping, name):
    # A str-subclass key hash-equals the field name without being
    # it, so a plain lookup spells the documented record through
    # a key nobody modelled. Only an exact str key is the field;
    # anything else is the missing field the plain lookup already
    # refused with KeyError.
    if not any(type(key) is str and key == name for key in mapping):
        raise KeyError(name)
    return mapping[name]


def leaf_value(f10):
    """Leaf 0x5dd3570: [F + 0x10] + 62, 64-bit wrapping."""
    return (_exact(f10, "f10") + 62) & MASK


def _entry_list(entries):
    """Materialize the entry range once, refusing aliasing shapes.

    The range is a sequence of entry dicts. A dict/str/bytes
    ``entries`` would otherwise be walked as its keys/characters,
    and a one-shot iterator would be consumed by ``sums`` before
    ``report`` could count it. Each entry must be the documented
    plain dict, not a list/str that crashes on ``entry["f10"]``.
    """
    if entries is None or isinstance(entries, (str, bytes, bytearray, dict)):
        raise ValueError("entries must be a sequence of entry dicts")
    if isinstance(entries, (list, tuple)) \
            and type(entries) not in (list, tuple):
        # A list/tuple subclass spells the entry range through
        # __iter__; a one-shot iterator stays supported.
        raise ValueError("entries must be a sequence of entry dicts")
    try:
        materialized = list(entries)
    except TypeError:
        raise ValueError("entries must be a sequence of entry dicts") from None
    for entry in materialized:
        if type(entry) is not dict:
            raise ValueError("entry must be an exact dict")
    return materialized


def sums(entries):
    """(leaf_sum, other_sum) over the entry range, both wrapping."""
    leaf_sum = 0
    other_sum = 0
    for entry in _entry_list(entries):
        leaf_sum = (leaf_sum + leaf_value(_field(entry, "f10"))) & MASK
        other_sum = (other_sum + _exact(_field(entry, "e50"), "e50")) & MASK
    return leaf_sum, other_sum


def amplification(leaf_sum, other_sum):
    """The ratio arm: 0.0 when other_sum >= leaf_sum (unsigned), else the
    IEEE double leaf_sum / (leaf_sum - other_sum)."""
    leaf_sum = _exact(leaf_sum, "leaf_sum")
    other_sum = _exact(other_sum, "other_sum")
    if other_sum >= leaf_sum:
        return 0.0
    return float(leaf_sum) / float(leaf_sum - other_sum)


def format_double(value):
    """Default ostream double format: 6 significant digits, %g style."""
    # Exact int/float only: an int/float subclass can override
    # __format__ and report a ratio the native double never held
    # (bool is already excluded, as type(True) is bool).
    if type(value) not in (int, float):
        raise ValueError("value must be a number")
    return format(value, ".6g")


def check_append_room(existing_len, append_len):
    """Guard at 0x5ef086d..0x5ef087e before basic_string::_M_append (0x5ef0887).

    In the binary:
      movabs $0x3fffffffffffffff,%rax
      sub    0x8(%r13),%rax
      cmp    %rdx,%rax
      jb     0x5ef09f9  (__throw_length_error)
    """
    if type(existing_len) is not int or existing_len < 0 or existing_len > MAX_STRING_SIZE:
        raise ValueError("existing_len must be an exact int in 0..MAX_STRING_SIZE")
    if type(append_len) is not int or append_len < 0:
        raise ValueError("append_len must be an exact non-negative int")
    if MAX_STRING_SIZE - existing_len < append_len:
        raise ValueError("basic_string::append length_error")


def report(entries):
    """The full report string the getter appends into *out."""
    # Materialize before summing: a one-shot iterator consumed by
    # sums() would leave len(entries) below with nothing to count
    # (TypeError after the sums were already computed).
    entries = _entry_list(entries)
    leaf_sum, other_sum = sums(entries)
    ratio = amplification(leaf_sum, other_sum)
    return (
        f"Number of blob files: {len(entries)}"
        f"\nTotal size of blob files: {leaf_sum}"
        f"\nTotal size of garbage in blob files: {other_sum}"
        f"\nBlob file space amplification: {format_double(ratio)}\n"
    )


def run_reporter(outer, out=""):
    """(outer, out) shape: outer["member788"]["sub30"]["entries"]; appends
    the formatted report onto ``out`` via basic_string::_M_append (0x5ef0887)
    and returns (1, out + report_string)."""
    # The outer/member/sub records are the documented plain
    # dicts: a dict subclass spells the member reads, and a
    # list/str outer crashes raw on the first field read. A
    # missing field keeps its KeyError, mirroring the native
    # unchecked dereferences.
    if type(outer) is not dict:
        raise ValueError("outer must be an exact dict")
    member = _field(outer, "member788")
    if type(member) is not dict:
        raise ValueError("member788 must be an exact dict")
    sub = _field(member, "sub30")
    if type(sub) is not dict:
        raise ValueError("sub30 must be an exact dict")
    entries = _field(sub, "entries")
    text = report(entries)
    # *out is read after the report string is built (0x5ef0877..0x5ef0887):
    # validate exact str, check max_size() room, and append (not assign).
    if type(out) is not str:
        raise ValueError("out must be an exact str")
    try:
        out_bytes = len(out.encode("utf-8"))
    except UnicodeEncodeError as exc:
        raise ValueError("out must be valid UTF-8 text") from exc
    check_append_room(out_bytes, len(text.encode("utf-8")))
    return 1, out + text


if __name__ == "__main__":
    try:
        assert run_reporter({"member788": {"sub30": {"entries": []}}}) == (
            1,
            "Number of blob files: 0\nTotal size of blob files: 0"
            "\nTotal size of garbage in blob files: 0"
            "\nBlob file space amplification: 0\n",
        )
        print("blob_file_report_115 smoke OK")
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
