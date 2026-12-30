"""Node #115 ingest-behind admission gate (0x5ebd1c0) with its status builder.

RE-001 work item. The gate is a complete behavior, not a lone-window
fragment: it consults the node's selector-inversion wrapper (0x5ebd130,
pinned by the earlier RE-001 item for that wrapper and referenced here,
not re-claimed), scans every group record except the last one for an
element whose +0x18 field is zero, and returns a Status object by
pointer: OK on the clean path, or an error Status carrying one of two
RocksDB-style ingest_behind diagnostic strings on the report paths.

Native layout (all offsets from the disassembly of work/hl-node-115.bin,
bound to provenance/artifacts.json digest a6e2897c...5301):

  gate(status_out, source, third):
    struct = source + 0x40            (a struct object)
    count  = signed32(struct + 0x650)
    link   = struct + 0x30            (a link object)
    wrapper(source, third, count - 1)  (32-bit wrap; see wrapper_value)
    if (wrapper & 0xff) == 0:
        build_status(status_out, 4, 0, 0, BOTTOM_MSG, "")
        return status_out
    count2 = signed32([source + 0x40] + 0x650)
    if count2 <= 1:
        third + 0x390 = count - 1     (first read, 32-bit)
        status_out = OK               (clean path below)
        return status_out
    array = link + 0xad8               (24-byte records, original link)
    for record in array[0:count2-1]:    (the last record is NOT scanned)
        begin, end = record + 0x00, record + 0x08  (8-byte elements)
        for element in elements(begin, end):
            if [element + 0x18] == 0:
                build_status(status_out, 4, 0, 0, UPPER_MSG, "")
                return status_out
    third + 0x390 = count - 1
    status_out = OK
    return status_out

Wrapper (0x5ebd130, restated from its own RE-001 item so this model is
self-contained; the selector itself stays an oracle because its
dispatch callee 0x5f6a820 is not modelled):

  wrapper_value(index, selector_obj, rec1, rec2, selector):
    if index == 0: return 1           (no selector call, no field read)
    return (selector(selector_obj, index, rec1, rec2) ^ 1) & 0xFFFFFFFF
  where selector_obj = link + 0x40,
        rec1 = (third + 0x20, (third + 0x28 - 8) mod 2**64),
        rec2 = (third + 0x40, (third + 0x48 - 8) mod 2**64).

Status builder (0x61cf670, the shared Status constructor; modelled in
full because the gate's observable output IS the Status contents):

  build_status(out, code, byte1, byte2, msg1, msg2):
    out.code = code & 0xFF; out.byte1 = byte1; out.byte2 = byte2
    out.word3 = 0; out.byte5 = 0
    out.message = msg1 + (": " + msg2 if msg2 else "")
    (the previous message buffer is released; the new buffer is stored
    at out + 0x08. Bytes 6-7 of the Status are written by NEITHER the
    clean path nor the builder, so they are outside this model.)

Assumptions recorded explicitly:
  * The caller supplies each record reached by the scan. A missing
    record raises at its first use, after any earlier error return.
  * Element pointers are non-null; a null element would fault natively
    and is rejected here.
  * The selector oracle returns a 32-bit result. The wrapper inverts
    bit zero in EAX. The gate tests AL only.

Negative counts take the same unsigned branches as the native
code only through the selector oracle. Raw fields are read at
native width: count/index as the signed 32-bit value at
struct + 0x650 (wrapping modulo 2**32) and the third-object
fields as qwords (modulo 2**64); otherwise the model follows
the native control flow exactly.
"""

BOTTOM_MSG = "Can't ingest_behind file as it doesn't fit at the bottommost level!"
UPPER_MSG = (
    "Can't ingest_behind file as despite allow_ingest_behind=true "
    "there are files with 0 seqno in database at upper levels!"
)

MASK64 = (1 << 64) - 1
MASK32 = (1 << 32) - 1


def wrap32(value):
    """Wrap an integer to the signed 32-bit range."""
    if type(value) is not int:
        raise ValueError("value must be an exact integer")
    # MASK32 is the int32 width: rebound, counts wrapped
    # at a foreign width.
    if globals().get("MASK32") != (1 << 32) - 1:
        raise ValueError("MASK32 constant is not pinned")
    value &= MASK32
    return value - (1 << 32) if value >= (1 << 31) else value


def _qword(value, name):
    # Exact integers only: an int subclass with a lying __and__
    # invents the qword the gate then branches on.
    if type(value) is not int:
        raise ValueError("%s must be an exact integer qword" % name)
    # MASK64 is the qword width: rebound, fields read
    # foreign.
    if globals().get("MASK64") != (1 << 64) - 1:
        raise ValueError("MASK64 constant is not pinned")
    return value & MASK64


def _int32(value, name):
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return wrap32(value)


def _exact_dict(value, name):
    # The modelled objects are plain dicts: a subclass whose
    # __getitem__/__setitem__ disagrees with its stored fields
    # feeds the gate values never stored, or silently drops the
    # status/third stores the caller then reads back. Keys are
    # exact strings too: a str-subclass key hashes and compares
    # equal to the field name, so it spells a native field the
    # caller never stored under that name.
    if type(value) is not dict or any(type(key) is not str
                                      for key in value):
        raise ValueError("%s must be the exact dict" % name)
    return value


def _field(container, key, name):
    # A missing modelled field is a modelling gap, refused with
    # the ValueError every other shape check here raises, not a
    # raw KeyError escaping mid-gate (after the selector oracle
    # has already run, for the record-array read).
    try:
        return container[key]
    except KeyError:
        raise ValueError("%s is missing field %r" % (name, key)) \
            from None


def build_status(out, code, byte1, byte2, msg1, msg2):
    """Model of the Status builder at 0x61cf670.

    ``out`` is a dict representing the 16-byte Status object; it is
    mutated in place and returned. ``msg1`` and ``msg2`` are the two
    slices (data, length) collapsed to plain strings here: the native
    code concatenates them with ": " only when the second slice is
    non-empty, and stores a fresh NUL-terminated copy.
    """
    _exact_dict(out, "status out")
    if type(msg1) is not str or type(msg2) is not str:
        raise ValueError("status messages must be exact strings")
    # The slices are native byte strings stored as a fresh
    # NUL-terminated copy: a lone surrogate has no UTF-8
    # encoding for that copy, and an embedded NUL would end
    # the stored C string before the joined tail. Neither
    # spelling can be the message the builder stores, so
    # refuse both before any field is written.
    if any(ord(ch) == 0 or 0xD800 <= ord(ch) <= 0xDFFF
           for msg in (msg1, msg2) for ch in msg):
        raise ValueError("status messages must be encodable "
                         "NUL-free strings")
    # Code/bytes are single native bytes: validate all three
    # before writing any, so a refused byte leaves out untouched.
    fields = []
    for name, value in (("code", code), ("byte1", byte1),
                        ("byte2", byte2)):
        if type(value) is not int:
            raise ValueError("%s must be an exact byte" % name)
        fields.append(value & 0xFF)
    out["code"], out["byte1"], out["byte2"] = fields
    out["word3"] = 0
    out["byte5"] = 0
    out["message"] = msg1 + (": " + msg2 if msg2 else "")
    return out


def clean_status(out):
    """Model of the gate's clean path: the written Status bytes are 0.

    Bytes 6-7 are untouched by the native clean path, so they are not
    part of the returned record.
    """
    _exact_dict(out, "status out")
    out["code"] = 0
    out["byte1"] = 0
    out["byte2"] = 0
    out["word3"] = 0
    out["byte5"] = 0
    out["message"] = None
    return out


def wrapper_value(index, selector_obj, rec1, rec2, selector):
    """Model of the selector-inversion wrapper at 0x5ebd130.

    ``index`` is the 32-bit value the gate passes (count - 1).
    ``selector`` is an oracle callable taking
    (selector_obj, index, rec1, rec2) and returning a 32-bit result.
    """
    index = _int32(index, "index")
    if index == 0:
        return 1
    if not callable(selector):
        raise ValueError("selector oracle must be callable")
    result = selector(selector_obj, index, rec1, rec2)
    if type(result) is not int:
        raise ValueError("selector oracle must return an exact integer")
    return (result & MASK32) ^ 1


def check_ingest_behind(source, third, selector, status):
    """Model of the gate at 0x5ebd1c0. Returns the mutated ``status``.

    ``source`` is {"struct40": {"count": int32, "link": link}} where
    ``link`` is {"selector": opaque, "array": [records]} and each
    record is a list of elements; each element is the integer value of
    its +0x18 field, or None for a null element pointer (rejected).
    ``third`` is {"f20": int, "f28": int, "f40": int, "f48": int,
    "f390": int or None}; the f390 field is set only on the clean
    path. ``selector`` is the oracle callable from wrapper_value.
    """
    # Gate messages are pinned: rebound, the status
    # carried foreign text.
    if globals().get("BOTTOM_MSG") != "Can"+chr(39)+"t ingest_behind file as it doesn"+chr(39)+"t fit at the bottommost level!" or \
            globals().get("UPPER_MSG") != "Can"+chr(39)+"t ingest_behind file as despite allow_ingest_behind=true there are files with 0 seqno in database at upper levels!":
        raise ValueError("ingest messages are not pinned")
    _exact_dict(source, "source")
    _exact_dict(third, "third")
    _exact_dict(status, "status")
    struct = _exact_dict(_field(source, "struct40", "source"),
                         "source struct")
    count = _int32(_field(struct, "count", "source struct"), "count")
    link = _exact_dict(_field(struct, "link", "source struct"), "link")
    index = wrap32(count - 1)
    # At zero, 0x5ebd14f returns 1 before reading the selector inputs.
    if index:
        current = _exact_dict(_field(source, "struct40", "source"),
                              "source struct")
        first = _qword(_field(third, "f20", "third"), "third+0x20")
        selector_obj = _field(
            _exact_dict(_field(current, "link", "source struct"),
                        "link"), "selector", "link")
        rec1 = (first,
                (_qword(_field(third, "f28", "third"),
                        "third+0x28") - 8) & MASK64)
        rec2 = (_qword(_field(third, "f40", "third"), "third+0x40"),
                (_qword(_field(third, "f48", "third"),
                        "third+0x48") - 8) & MASK64)
        wrapped = wrapper_value(index, selector_obj, rec1, rec2, selector)
    else:
        wrapped = 1
    if (wrapped & 0xff) == 0:
        return build_status(status, 4, 0, 0, BOTTOM_MSG, "")
    # 0x5ebd210 reloads through source. R14 keeps the original link
    # and R12D keeps the original index until the success store.
    count2 = _int32(
        _field(_exact_dict(_field(source, "struct40", "source"),
                           "source struct"),
               "count", "source struct"),
        "count")
    if count2 <= 1:
        third["f390"] = index
        return clean_status(status)
    array = _field(link, "array", "link")
    # The record array and each record are exact lists: a str
    # array/record iterates characters, a dict its keys, and a
    # lying list subclass invents the records the scan reads.
    if type(array) is not list:
        raise ValueError("record array must be the exact list")
    for pos in range(count2 - 1):
        if pos >= len(array):
            raise ValueError("record array shorter than reloaded count - 1")
        record = array[pos]
        if type(record) is not list:
            raise ValueError("record must be the exact list")
        for element in record:
            if element is None:
                raise ValueError("null element pointer")
            if _qword(element, "element +0x18 field") == 0:
                return build_status(status, 4, 0, 0, UPPER_MSG, "")
    third["f390"] = index
    return clean_status(status)
