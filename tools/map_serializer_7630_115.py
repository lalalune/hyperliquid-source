"""Model of node #115's options-map serializer 0x6097630 (RE-001).

Pins the dispatch table, the emission format, the Status propagation
and the empty-range outcome of the S0 writer behind the delimiter
pre-step 0x6098510, as read from work/hl-node-115.bin
(SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).
"""

TYPE_21 = 21
TYPE_22 = 22
FLAGS_SKIP_BIT = 0x2000

# Outcome tags returned by dispatch().
SKIP = "skip"
BLOCK_A = "block_a"
BLOCK_B = "block_b"
BLOCK_C = "block_c"

OK = 0


def _exact(value, name):
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value


def _bit(value, name):
    # record+0xd9 bit 0 / bit 7 are single bits: truthiness alone
    # would read "false", 2 or [] as a set/clear bit spelling no
    # record byte can carry.
    if type(value) is bool:
        return value
    if type(value) is int and value in (0, 1):
        return bool(value)
    raise ValueError("%s must be an exact bit: %r" % (name, value))


def _exact_str(value, name):
    if type(value) is not str:
        raise ValueError("%s must be an exact string: %r" % (name, value))
    return value


def _dword(value, name="dword field"):
    # The node holds type/verification/flags at +0xd0/+0xd4/+0xd8.
    # ConfigOptions+0x28 is also a dword (0x6097ef8).
    return _exact(value, name) & 0xFFFFFFFF


def dispatch_full(verification, flags, type_, opts_plus04, opts_plus28,
                  rec_d9_bit0, rec_d9_bit7):
    """Full dispatch including the record+0xd9 bit tests."""
    # Validate each field only on the arm that reads it, so a
    # skipped entry's unread fields stay unread.
    if _dword(verification, "verification") in (4, 5):
        return SKIP, "verification in {4, 5}"
    if _dword(flags, "flags") & FLAGS_SKIP_BIT:
        return SKIP, "flags & 0x2000"
    # 0x6097747 compares only the byte at ConfigOptions+0x04.
    if _exact(opts_plus04, "ConfigOptions+0x04") & 0xFF == 0:
        return BLOCK_A, "ConfigOptions+0x04 == 0"
    if _bit(rec_d9_bit0, "record+0xd9 bit 0"):
        return BLOCK_B, "record+0xd9 bit 0 set (ConfigOptions copy)"
    if _dword(type_, "type") in (TYPE_21, TYPE_22):
        # +0x28 == 2 admits block C without reading bit 7.
        if _dword(opts_plus28, "ConfigOptions+0x28") == 2 \
                or not _bit(rec_d9_bit7, "record+0xd9 bit 7"):
            return BLOCK_C, "type in {21, 22}"
        return SKIP, "type in {21, 22} but +0x28 != 2 and +0xd9 bit 7 set"
    return SKIP, "type not in {21, 22}"


def emit_entry(prefix, name, value, delimiter):
    """The emission for one entry: prefix + name + '=' + value + delimiter.

    Returns '' when the serialized value is empty: such an entry emits
    nothing into S0 (prefix/name/delimiter stay unread on that arm).
    """
    _exact_str(value, "value")
    if value == "":
        return ""
    return (_exact_str(prefix, "prefix") + _exact_str(name, "name")
            + "=" + value + _exact_str(delimiter, "delimiter"))


def serialize_map(entries, prefix="", delimiter="; ",
                  opts_plus04=0, opts_plus28=0):
    """Simulate 0x6097630 over a list of entries.

    Each entry is a dict with keys: verification, flags, type,
    name, value (the serializer's value string, '' when empty),
    serialize_error (Status code the per-entry serializer returns,
    0 for kOk), rec_d9_bit0, rec_d9_bit7.
    Returns (status_code, out_text). On a serializer error the Status
    propagates and iteration stops immediately; an empty entry list
    yields (0, '').
    """
    # Entries are a list of plain entry dicts: a dict/str range
    # would iterate keys/characters and crash in the field reads,
    # and a dict subclass can alias the reads dispatch performs.
    if type(entries) is not list:
        raise ValueError("entries must be an exact list: %r" % (entries,))
    out = ""
    for entry in entries:
        if type(entry) is not dict:
            raise ValueError("entry must be an exact dict: %r" % (entry,))
        outcome, _reason = dispatch_full(
            entry["verification"], entry["flags"], entry["type"],
            opts_plus04, opts_plus28,
            entry.get("rec_d9_bit0", False),
            entry.get("rec_d9_bit7", False))
        if outcome == SKIP:
            continue
        # The serializer Status code is one byte: 256 reads as OK.
        error = _exact(entry.get("serialize_error", 0),
                       "serialize status") & 0xFF
        if error != 0:
            return error, out
        out += emit_entry(prefix, entry["name"], entry["value"], delimiter)
    return OK, out
