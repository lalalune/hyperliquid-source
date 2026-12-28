"""Python model of node #115 routine 0x5d50400 (RE-001 shared copy).

The routine takes a destination pointer in rdi and a source pointer in
rsi, copies exactly 16 bytes, and then, when the copied record's
second qword is non-null, increments the dword at that target's +0x08
slot by one. The copy source is the record at (rsi) by default, or the
record at (rsi + 0x20) when the selector at (rsi + 0x10) is non-null
and the byte at selector + 0x68 is nonzero. The increment is a plain
add when the flag byte reached through the pointer held at 0x64ed290
is nonzero, and a locked add when that flag byte is zero; both add
exactly one, modulo 2**32.

A source is a dict with "base" (16 bytes), "alt" (16 bytes) and
"selector" (None, or a dict with "byte_68" 0/1). A control target is
a dict with "count" (the dword at +0x08) and any other fields, which
the routine never touches. The copied record's second qword is
modelled as the control target itself or None: copy_shared returns
(dest_bytes, ops), where ops records ("copy", "base"|"alt") and, when
a control target is present, ("add"|"lock_add", target, new_count).
A record that is not exactly 16 bytes is rejected with ValueError.
The selector value is the byte at selector + 0x68 and the count is
the dword at the target's +0x08, both read at native width: bits
above the byte/dword never participate. Bool/non-integer selector
or count inputs are still refused.
"""

RECORD_BYTES = 16
UINT32_MAX = 2 ** 32 - 1
MASK64 = (1 << 64) - 1


def _is_null_qword(value):
    # 0x5d5040b / 0x5d50421: test %rdx,%rdx; je tests 64-bit selector/control against 0.
    return value is None or (type(value) is int and (value & MASK64) == 0)


def _field(mapping, name):
    # Only an exact str key spells the documented field: a
    # str-subclass key hash-equals base/alt/selector/byte_68/count,
    # so mapping[name] read (and the count store wrote) a slot
    # nobody stored under that name, as the sibling
    # record_copy_4fce0_115 model already refuses. A missing exact
    # field keeps KeyError; extra fields stay unread.
    for key in mapping:
        if type(key) is str and key == name:
            return mapping[key]
    raise KeyError(name)


def _exact_dict(value, name):
    # The source, selector and control are the plain dicts of
    # the documented shapes: a dict subclass can spell the
    # selector byte, the selected record or the count through
    # __getitem__, and a list/string crashed raw on the field
    # read instead of refusing.
    if type(value) is not dict:
        raise ValueError("%s must be an exact dict" % name)
    return value


def _check_record(name, value):
    # The record is 16 raw bytes: an exact byte buffer spelling
    # counts, measured in underlying bytes (a multi-byte-format
    # memoryview of 8 elements is the 16-byte record). A bytes
    # subclass can lie about the buffer it spells; lists refuse.
    # Identity, not membership: `type(value) in (...)` compares
    # with ==, so a non-buffer class whose metaclass __eq__ always
    # answers True passed and spelled the record via __bytes__.
    if (type(value) is not bytes and type(value) is not bytearray
            and type(value) is not memoryview) or (
            type(value) is memoryview and (value.ndim != 1
                                           or not value.c_contiguous)):
        # bytes() compacts a strided view into a 16-byte record
        # that exists nowhere contiguously in the caller buffer,
        # and flattens a multi-dimensional (or 0-d) C-contiguous
        # view into the same record.
        raise ValueError("%s record must be exactly %d bytes"
                         % (name, RECORD_BYTES))
    data = bytes(value)
    if len(data) != RECORD_BYTES:
        raise ValueError("%s record must be exactly %d bytes"
                         % (name, RECORD_BYTES))
    return data


def _byte(value):
    if type(value) is not int:
        raise ValueError("byte_68 must be an integer byte 0..255")
    return value & 0xFF


def _count(value):
    if type(value) is not int:
        raise ValueError("count must be an unsigned 32-bit integer")
    return value & UINT32_MAX


def _copy(source):
    _exact_dict(source, "source")
    selector = _field(source, "selector")
    if not _is_null_qword(selector):
        _exact_dict(selector, "selector")
    if not _is_null_qword(selector) and _byte(_field(selector, "byte_68")) != 0:
        dest = _check_record("alt", _field(source, "alt"))
        kind = "alt"
    else:
        dest = _check_record("base", _field(source, "base"))
        kind = "base"
    return dest, [("copy", kind)]


def _flag(value):
    # The flag reached through 0x64ed290 is one byte: bool or exact
    # byte spellings only, wide values read at byte width.
    if type(value) is bool:
        return value
    return _byte(value) != 0


def _increment(ops, control, flag_nonzero):
    # Validate the control shape, flag and count before the
    # store: a refused spelling leaves the control untouched.
    _exact_dict(control, "control")
    plain = _flag(flag_nonzero)
    count = (_count(_field(control, "count")) + 1) & UINT32_MAX
    control["count"] = count
    ops.append(("add" if plain else "lock_add", control, count))


def copy_shared(source, control, flag_nonzero):
    """Trace the copy with an already resolved control and flag condition."""
    dest, ops = _copy(source)
    if not _is_null_qword(control):
        _increment(ops, control, flag_nonzero)
    return dest, ops


def copy_shared_by_address(source, controls, flag_byte):
    """Resolve the copied pointer using an address-to-control mapping.

    The supplied flag byte represents the load through 0x64ed290.
    An unmapped nonzero pointer stops the model with KeyError.
    """
    dest, ops = _copy(source)
    # 0x5d5041d and 0x5d50458 both read back the destination's +8.
    address = int.from_bytes(dest[8:], "little")
    if address:
        if type(flag_byte) is not int:
            raise ValueError("flag must be an integer")
        # The mapping is keyed by the copied qword address: a
        # True/1.0 key hash-equals address 1 without being it,
        # and a dict subclass spells the target it returns.
        _exact_dict(controls, "controls")
        if not any(type(key) is int and key == address
                   for key in controls):
            raise KeyError(address)
        _increment(ops, controls[address], (flag_byte & 0xff) != 0)
    return dest, ops


def make_source(base, alt, selector_byte_68=None):
    """Build a source; selector_byte_68 None means a null selector.

    Only the record the selector selects is read (and validated);
    the unselected record is carried untouched, exactly as the
    routine never loads it.
    """
    if selector_byte_68 is None:
        return {"base": _check_record("base", base), "alt": alt,
                "selector": None}
    byte = _byte(selector_byte_68)
    if byte != 0:
        return {"base": base, "alt": _check_record("alt", alt),
                "selector": {"byte_68": byte}}
    return {"base": _check_record("base", base), "alt": alt,
            "selector": {"byte_68": byte}}
