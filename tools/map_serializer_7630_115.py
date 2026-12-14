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


def _exact_bit(value, name):
    if type(value) is not bool:
        raise ValueError("%s must be an exact bool" % name)
    return value


def _exact_text(value, name):
    if type(value) is not str:
        raise ValueError("%s must be an exact string" % name)
    return value


def _field(entry, name, default=None, required=True):
    if type(entry) is not dict:
        raise ValueError("entry must be an exact dict")
    for key in entry:
        if key == name and type(key) is not str:
            raise ValueError("%s key must be an exact string" % name)
    if required:
        return entry[name]
    return entry.get(name, default)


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
    if _exact_bit(rec_d9_bit0, "record+0xd9 bit 0"):
        return BLOCK_B, "record+0xd9 bit 0 set (ConfigOptions copy)"
    if _dword(type_, "type") in (TYPE_21, TYPE_22):
        if _dword(opts_plus28, "ConfigOptions+0x28") == 2 \
                or not _exact_bit(rec_d9_bit7, "record+0xd9 bit 7"):
            return BLOCK_C, "type in {21, 22}"
        return SKIP, "type in {21, 22} but +0x28 != 2 and +0xd9 bit 7 set"
    return SKIP, "type not in {21, 22}"


def emit_entry(prefix, name, value, delimiter):
    """The emission for one entry: prefix + name + '=' + value + delimiter.

    Returns '' when the serialized value is empty: such an entry emits
    nothing into S0.
    """
    _exact_text(value, "value")
    if value == "":
        return ""
    return (_exact_text(prefix, "prefix") + _exact_text(name, "name")
            + "=" + value + _exact_text(delimiter, "delimiter"))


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
    if type(entries) is not list:
        raise ValueError("entries must be an exact list")
    out = ""
    for entry in entries:
        outcome, _reason = dispatch_full(
            _field(entry, "verification"), _field(entry, "flags"),
            _field(entry, "type"),
            opts_plus04, opts_plus28,
            _field(entry, "rec_d9_bit0", False, required=False),
            _field(entry, "rec_d9_bit7", False, required=False))
        if outcome == SKIP:
            continue
        # The serializer Status code is one byte: 256 reads as OK.
        error = _exact(_field(entry, "serialize_error", 0,
                              required=False),
                       "serialize status") & 0xFF
        if error != 0:
            return error, out
        out += emit_entry(prefix, _field(entry, "name"),
                          _field(entry, "value"), delimiter)
    return OK, out
