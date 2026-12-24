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

_MISSING = object()


def _exact(value, name):
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value


def _dword(value, name="dword field"):
    # The node holds type/verification/flags at +0xd0/+0xd4/+0xd8.
    # ConfigOptions+0x28 is also a dword (0x6097ef8).
    return _exact(value, name) & 0xFFFFFFFF


def _bit(value, name):
    # The record+0xd9 bits are single bits carried as bools: a
    # truthy spelling such as "false" or 1 must not dispatch as a
    # set bit (bit 0 would take block B, bit 7 would skip a
    # type-21/22 entry) any more than a bool may alias a dword.
    if type(value) is not bool:
        raise ValueError("%s must be a bool" % name)
    return value


def _text(value, name):
    # The emission is std::string text: only an exact str spells
    # it, and a lone surrogate has no UTF-8 encoding, so it would
    # land in S0 with no byte spelling. A non-text name/value
    # crashed with TypeError mid-emission instead of refusing.
    if type(value) is not str:
        raise ValueError("%s must be an exact string" % name)
    try:
        value.encode()
    except UnicodeEncodeError:
        raise ValueError("%s must be UTF-8 encodable" % name)
    return value


def _pinned(name, expected):
    # FLAGS_SKIP_BIT is the 0x2000 flags bit that skips an entry,
    # TYPE_21/TYPE_22 the types admitted to block C, and
    # SKIP/BLOCK_A/BLOCK_B/BLOCK_C/OK the outcome and status tags:
    # rebound or deleted, another skip bit or type passed as the
    # recorded dispatch.
    if type(globals().get(name)) is not type(expected) or \
            globals().get(name) != expected:
        raise ValueError("%s constant is not the pinned value"
                         " (missing field or rebound)" % name)

def _pinned_constants():
    _pinned('TYPE_21', 0x15)
    _pinned('TYPE_22', 0x16)
    _pinned('FLAGS_SKIP_BIT', 0x2000)
    _pinned('SKIP', 'skip')
    _pinned('BLOCK_A', 'block_a')
    _pinned('BLOCK_B', 'block_b')
    _pinned('BLOCK_C', 'block_c')
    _pinned('OK', 0x0)

def dispatch_full(verification, flags, type_, opts_plus04, opts_plus28,
                  rec_d9_bit0, rec_d9_bit7):
    """Full dispatch including the record+0xd9 bit tests."""
    # Validate each field only on the arm that reads it, so a
    # skipped entry's unread fields stay unread.
    _pinned_constants()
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
        # Bit 7 stays unread when +0x28 == 2 already admits block C.
        if _dword(opts_plus28, "ConfigOptions+0x28") == 2 \
                or not _bit(rec_d9_bit7, "record+0xd9 bit 7"):
            return BLOCK_C, "type in {21, 22}"
        return SKIP, "type in {21, 22} but +0x28 != 2 and +0xd9 bit 7 set"
    return SKIP, "type not in {21, 22}"


def emit_entry(prefix, name, value, delimiter):
    """The emission for one entry: prefix + name + '=' + value + delimiter.

    Returns '' when the serialized value is empty: such an entry emits
    nothing into S0.
    """
    # An empty value emits nothing and reads no other field, so
    # only the value itself is checked on that arm.
    _pinned_constants()
    if _text(value, "value") == "":
        return ""
    return (_text(prefix, "prefix") + _text(name, "name") + "="
            + value + _text(delimiter, "delimiter"))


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
    # The entry range is the documented list/tuple of exact dict
    # records: a dict `entries` would be walked by its keys, a str
    # by its characters and a generator consumed once, none of
    # which is the entry array the binary walks; a dict-subclass
    # entry could also lie through __getitem__/get about the
    # fields dispatch reads. Refuse those shapes with ValueError
    # instead of crashing mid-serialization with TypeError.
    _pinned_constants()
    if type(entries) not in (list, tuple):
        raise ValueError("entries must be an exact list/tuple")
    out = ""
    for entry in entries:
        if type(entry) is not dict or any(
                type(key) is not str for key in entry):
            raise ValueError("entry must be an exact dict with exact str keys")
        # A missing field is a sentinel, not a KeyError: the exact
        # field checks in dispatch_full/emit_entry refuse it with
        # ValueError only on the arm that actually reads it, so a
        # skipped entry's absent flags/type/name/value stay unread
        # exactly as an invalid-typed unread field does.
        outcome, _reason = dispatch_full(
            entry.get("verification", _MISSING),
            entry.get("flags", _MISSING),
            entry.get("type", _MISSING),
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
        out += emit_entry(prefix, entry.get("name", _MISSING),
                          entry.get("value", _MISSING), delimiter)
    return OK, out
