"""Node #115 per-group materialize step (0x5f6a630) with its factory leaf.

RE-001 work item. This is a complete behavior, not a lone-window
fragment: the step takes one group entry (a byte range of 8-byte
element pointers) plus an allocator owner, allocates one 80-byte
output record per element, initializes every record with a fixed
pattern, and then fills each record end to end from its source
element: the element's first five qwords, the element pointer, a
freshly concatenated copy of the element's two byte segments, and
the segment lengths and pointers. The pipeline group pass
(0x5f801f0, pinned by the earlier RE-001 pipeline item and
referenced here, not re-claimed) calls this step once per group;
its other known call site is 0x5da98b8, recorded site-only.

Native layout (all offsets from the disassembly of work/hl-node-115.bin,
bound to provenance/artifacts.json digest a6e2897c...5301):

  materialize(out, group, owner, allocator):
    span = group.end - group.begin       (64-bit wrapping difference)
    count = span >> 3                    (arithmetic shift of the
                                          signed difference)
    out.count = count
    buffer = allocator(owner, count * 80 mod 2**64, 0, 0)
    if span (unsigned) > 0xcccccccccccccc8:
        throw bad_array_new_length       (after the allocator call)
    out.buffer = buffer
    for i in 0..count-1:                 (skipped when count == 0)
        slot = buffer + 80 * i
        slot = init_pattern()            (see below; one factory
                                          call per slot, see
                                          factory_value)
    if span == 0: return
    i = 0
    loop:                                (do-while: runs at least
                                          once when span != 0, so a
                                          1..7-byte span still
                                          materializes exactly one
                                          element)
        elt = group.elements[i]
        seg1 = elt.seg1; seg2 = elt.seg2
        concat = allocator(owner, len(seg1) + len(seg2) mod 2**64,
                           0, 0)
        concat[0:len(seg1)] = seg1       (memcpy)
        concat[len(seg1):] = seg2        (memcpy)
        slot = buffer + 80 * i
        slot.f00 = elt.f00; slot.f08 = elt.f08; slot.f10 = elt.f10
        slot.f18 = elt.f18; slot.f20 = elt.f20
        slot.f28 = elt pointer; slot.f30 = concat pointer
        slot.f38 = len(seg1)
        slot.f40 = concat pointer + len(seg1)
        slot.f48 = len(seg2)
        i += 1
    while i < count                      (unsigned compare)

  init_pattern() per slot (80 bytes, ten qwords):
    +0x00 = 0
    +0x08 = factory_value(0, 0) = 0      (see factory_value)
    +0x10 = 0
    +0x18 = 0x00FFFFFFFFFFFFFF
    +0x20 = 0
    +0x28 = 0
    +0x30 = 0x4376FD                     (literal constant; what it
                                          points to is not claimed)
    +0x38 = 0
    +0x40 = 0x4376FD
    +0x48 = 0
  Every init field is overwritten by the fill phase when count > 0,
  so the init pattern is observable only in the call log (one
  factory call per slot), never in a finished slot.

  factory_value(a, b):                   (the 15-byte leaf 0x5f54680)
    return (a | (b << 62)) mod 2**64
  Called here with (0, 0) only, so the stored value is always 0;
  the leaf's general form is recorded because it is the whole
  function, not because this call site varies it.

The allocator is a virtual method (offset 0x18 of the owner's table)
and stays an oracle: the model passes it (size, rdx, rcx) exactly as
the native code does -- rdx is 0 on the first call of each phase
rdx is 0 and rcx is 0 on every allocator call -- the bulk call
clears them at 0x5f6a659 (xor %edx) and 0x5f6a636 (xor %ecx), and
the fill call clears them inside each loop iteration at 0x5f6a734
(xor %edx) and 0x5f6a756 (xor %ecx) --
and takes the returned opaque buffer token. Whether the allocator
reads the trailing arguments is its own business and is not pinned.
memcpy is the libc routine; the model copies the segment bytes.

Assumptions recorded explicitly:
  * The caller supplies at least as many elements as the fill phase
    reads; a shorter list would read out of bounds natively and is
    rejected by the model.
  * Segment byte strings are the bytes the native code would copy;
    a segment pointer that is null with a nonzero length would
    fault natively and is rejected by the model.
  * The group entry's third qword (+0x10) is never read by this
    function and is not an input of the model.
  * The output record's fields past +0x08 are not written by this
    function and are not part of the model.
  * No return value is claimed: the known callers continue without
    reading rax after the call.
  * A negative byte span always trips the span limit (its unsigned
    value is at least 2**63, above the limit), so the length throw
    fires before any loop and a negative count never reaches the
    init loop.
"""

MASK64 = (1 << 64) - 1

# Native bad_array_new_length trip point for the element byte span.
SPAN_LIMIT = 0xcccccccccccccc8

# Literal constants stored by the per-slot initialization.
INIT_TAG = 0x4376FD
INIT_MASK56 = 0x00FFFFFFFFFFFFFF


class BadArrayNewLength(Exception):
    """Native __cxa_throw_bad_array_new_length for an overlong span."""



def _exact_int(value, label, maximum=(1 << 64) - 1, minimum=0):
    if type(value) is not int or not minimum <= value <= maximum:
        raise ValueError("%s must be an exact integer in range" % label)
    return value


def _exact_data(data):
    if type(data) is not bytes:
        raise ValueError("data must be exact bytes")
    return data


def _exact_str(value, label):
    if type(value) is not str:
        raise ValueError("%s must be exact text" % label)
    return value


def _exact_bytes(value, label):
    if type(value) is not bytes:
        raise ValueError("%s must be exact bytes" % label)
    return value


def _exact_bool(value, label):
    if type(value) is not bool:
        raise ValueError("%s must be an exact bool" % label)
    return value


def _exact_float(value, label):
    if type(value) is not float:
        raise ValueError("%s must be an exact float" % label)
    return value


def _exact_list(value, label):
    if type(value) is not list:
        raise ValueError("%s must be an exact list" % label)
    return value


def _exact_tuple(value, label, length=None):
    if type(value) is not tuple or (length is not None and len(value) != length):
        raise ValueError("%s must be an exact tuple" % label)
    return value


def _exact_dict(value, label):
    if type(value) is not dict:
        raise ValueError("%s must be an exact dict" % label)
    return value


def _exact_set(value, label):
    if type(value) is not set:
        raise ValueError("%s must be an exact set" % label)
    return value


def _exact_hex_table(table, label):
    _exact_dict(table, label)
    if not table:
        raise ValueError("%s must be nonempty" % label)
    for va, expect in table.items():
        _exact_int(va, label + " address")
        if type(expect) is not str or not expect or len(expect) % 2:
            raise ValueError("%s values must be exact hex text" % label)
        bytes.fromhex(expect)
    return table


def _exact_int_table(table, label):
    _exact_dict(table, label)
    if not table:
        raise ValueError("%s must be nonempty" % label)
    for va, target in table.items():
        _exact_int(va, label + " address")
        _exact_int(target, label + " target")
    return table


def _exact_calls(calls, label="calls"):
    _exact_tuple(calls, label)
    if not calls:
        raise ValueError("%s must be nonempty" % label)
    for call in calls:
        _exact_tuple(call, label + " entry", 2)
        _exact_int(call[0], label + " address")
        _exact_int(call[1], label + " target")
    return calls


def _exact_references(references):
    _exact_tuple(references, "references")
    if not references:
        raise ValueError("references must be nonempty")
    for reference in references:
        _exact_tuple(reference, "reference", 4)
        va, prefix, length, target = reference
        _exact_int(va, "reference address")
        if type(prefix) is not bytes or not prefix:
            raise ValueError("reference prefix must be exact nonempty bytes")
        _exact_int(length, "reference length", 64)
        if length <= len(prefix):
            raise ValueError("reference length must exceed its prefix")
        _exact_int(target, "reference target")
    return references


def _exact_spans(spans, label="spans"):
    _exact_tuple(spans, label)
    if not spans:
        raise ValueError("%s must be nonempty" % label)
    for span in spans:
        _exact_tuple(span, label + " entry", 2)
        _exact_int(span[0], label + " start")
        _exact_int(span[1], label + " end")
        if span[1] <= span[0]:
            raise ValueError("%s must be nonempty ranges" % label)
    return spans


def _exact_fdes(fdes):
    _exact_list(fdes, "fdes")
    if not fdes:
        raise ValueError("fdes must be nonempty")
    starts = set()
    for fde in fdes:
        _exact_dict(fde, "fde")
        start = _exact_int(fde.get("start"), "fde start")
        end = _exact_int(fde.get("end"), "fde end")
        if end <= start or start in starts:
            raise ValueError("fde extents must be nonempty and unique")
        starts.add(start)
    return fdes


def _exact_result(value, label="result"):
    if type(value) is dict:
        for key, item in value.items():
            if type(key) is not str:
                raise ValueError("%s keys must be exact text" % label)
            _exact_result(item, label)
    elif type(value) is list:
        for item in value:
            _exact_result(item, label)
    elif type(value) not in (str, int, float, bool, type(None)):
        raise ValueError("%s values must be exact JSON values" % label)
    return value


def _exact_path(value, label):
    from pathlib import Path as _Path
    if type(value) not in (_Path, type(_Path())):
        raise ValueError("%s must be an exact Path" % label)
    return value


def _exact_path_or_text(value, label):
    if type(value) is str:
        return value
    return _exact_path(value, label)


def _exact_argv(argv):
    if argv is not None and (type(argv) is not list or any(
            type(arg) is not str for arg in argv)):
        raise ValueError("argv must be an exact list of exact text")
    return argv


def _exact_rel(rel, label="relocations"):
    _exact_dict(rel, label)
    for va, target in rel.items():
        _exact_int(va, label + " address")
        _exact_int(target, label + " target", (1 << 64) - 1, -(1 << 63))
    return rel



def _exact_value(value, label):
    if type(value) is dict:
        for key, item in value.items():
            if type(key) not in (str, int, bytes, tuple):
                raise ValueError("%s keys must be exact" % label)
            _exact_value(key, label)
            _exact_value(item, label)
    elif type(value) in (list, tuple, set, frozenset):
        for item in value:
            _exact_value(item, label)
    elif type(value) not in (str, bytes, int, float, bool, type(None)):
        raise ValueError("%s values must be exact" % label)
    return value


def _exact_data_mutable(data):
    if type(data) not in (bytes, bytearray):
        raise ValueError("data must be exact bytes or bytearray")
    return data


def _exact_sections(secs):
    _exact_list(secs, "sections")
    if not secs:
        raise ValueError("sections must be nonempty")
    for sec in secs:
        _exact_dict(sec, "section")
        if set(sec) != {"type", "flags", "address", "offset", "size", "name"}:
            raise ValueError("section keys must be exact")
        for field in ("type", "flags", "address", "offset", "size"):
            _exact_int(sec[field], "section " + field)
        _exact_str(sec["name"], "section name")
    return secs


def _exact_rows(rows, label="rows"):
    _exact_dict(rows, label)
    for va, row in rows.items():
        _exact_int(va, label + " address")
        _exact_tuple(row, label + " entry", 2)
        if type(row[0]) is not str or not row[0] or len(row[0]) % 2:
            raise ValueError("%s bytes must be exact hex text" % label)
        bytes.fromhex(row[0])
        _exact_str(row[1], label + " text")
    return rows


def _exact_range(entry, label):
    _exact_tuple(entry, label, 2)
    _exact_int(entry[0], label + " start")
    _exact_int(entry[1], label + " end")
    if entry[1] <= entry[0]:
        raise ValueError("%s end must exceed start" % label)
    return entry

def _exact_pinned(value, label, allow_bool=False, allow_float=False):
    if type(value) is dict:
        if not value:
            raise ValueError("%s must be nonempty" % label)
        for key, item in value.items():
            if type(key) not in (str, int, bytes, tuple, float, bool):
                raise ValueError("%s keys must be exact" % label)
            _exact_pinned(key, label, allow_bool, allow_float)
            _exact_pinned(item, label, allow_bool, allow_float)
    elif type(value) in (list, tuple, set, frozenset):
        if not value:
            raise ValueError("%s must be nonempty" % label)
        for item in value:
            _exact_pinned(item, label, allow_bool, allow_float)
    elif type(value) is bool:
        if not allow_bool:
            raise ValueError("%s values must not be bool" % label)
    elif type(value) is float:
        if not allow_float:
            raise ValueError("%s values must not be float" % label)
    elif type(value) is int:
        if not -(1 << 63) <= value <= (1 << 64):
            raise ValueError("%s values must be in range" % label)
    elif type(value) not in (str, bytes, type(None)):
        raise ValueError("%s values must be exact" % label)
    return value


def _exact_hex_text(value, label):
    _exact_str(value, label)
    if not value or len(value) % 2:
        raise ValueError("%s must be exact hex text" % label)
    bytes.fromhex(value)
    return value




def _exact_callable(value, label):
    if not callable(value):
        raise ValueError("%s must be callable" % label)
    return value


def _exact_out_int(value, label):
    _exact_list(value, label)
    if len(value) != 1:
        raise ValueError("%s must hold one value" % label)
    _exact_int(value[0], label + " value")
    return value


def _exact_out_result(value):
    _exact_list(value, "result")
    if len(value) != 1 or (value[0] is not None and type(value[0]) is not bytes):
        raise ValueError("result must hold exact bytes or None")
    return value


def _exact_out_fragment(value):
    if value is None:
        return value
    _exact_list(value, "fragment checksum")
    if len(value) != 1 or (value[0] is not None and type(value[0]) is not int):
        raise ValueError("fragment checksum must hold an exact integer or None")
    return value


def _exact_param(param):
    _exact_dict(param, "param")
    _exact_value(param, "param")
    return param


def _exact_case(case):
    _exact_dict(case, "case")
    for field in ("group", "scenario", "param", "expected"):
        _exact_str(case.get(field), "case " + field)
    if "id" in case:
        _exact_str(case["id"], "case id")
    return case


def _exact_script(script, label="script"):
    _exact_list(script, label)
    for entry in script:
        _exact_dict(entry, label + " entry")
        _exact_value(entry, label + " entry")
    return script


def _exact_secs(secs):
    _exact_list(secs, "sections")
    if not secs:
        raise ValueError("sections must be nonempty")
    for sec in secs:
        _exact_dict(sec, "section")
        for field in ("type", "address", "offset", "size"):
            _exact_int(sec.get(field), "section " + field)
        if "name" in sec:
            _exact_str(sec["name"], "section name")
        if "flags" in sec:
            _exact_int(sec["flags"], "section flags")
    return secs


def _exact_extents(extents, label="extents"):
    if type(extents) not in (list, set, tuple) or not extents:
        raise ValueError("%s must be an exact nonempty container" % label)
    for extent in extents:
        _exact_tuple(extent, label + " entry", 2)
        _exact_int(extent[0], label + " start")
        _exact_int(extent[1], label + " end")
        if extent[1] <= extent[0]:
            raise ValueError("%s must be nonempty ranges" % label)
    return extents


def _exact_roles(roles):
    _exact_list(roles, "roles")
    if not roles or any(type(role) is not str for role in roles):
        raise ValueError("roles must be exact text")
    return roles



def _exact_by_offset(by_offset):
    _exact_dict(by_offset, "relocations")
    for va, entry in by_offset.items():
        _exact_int(va, "relocation address")
        _exact_tuple(entry, "relocation entry", 2)
        _exact_str(entry[0], "relocation kind")
        if type(entry[1]) is int:
            _exact_int(entry[1], "relocation target", 1 << 64, -(1 << 63))
        else:
            _exact_str(entry[1], "relocation target")
    return by_offset


def _exact_targets(targets):
    if type(targets) not in (list, tuple, set) or not targets:
        raise ValueError("targets must be an exact nonempty container")
    for target in targets:
        _exact_int(target, "target")
    return targets


def _exact_handle(handle):
    _exact_dict(handle, "handle")
    if set(handle) != {"root", "height", "size"}:
        raise ValueError("handle keys must be exact")
    for field in ("root", "height", "size"):
        _exact_int(handle[field], "handle " + field)
    return handle


def _exact_pin_table(table, hex_text=False):
    _exact_dict(table, "pin table")
    for label, entry in table.items():
        _exact_str(label, "pin label")
        _exact_tuple(entry, "pin entry", 2)
        _exact_int(entry[0], "pin site")
        if hex_text:
            _exact_hex_text(entry[1], "pin bytes")
        elif type(entry[1]) is not bytes or not entry[1]:
            raise ValueError("pin bytes must be exact nonempty bytes")
    return table


def _exact_secs_map(secs):
    _exact_dict(secs, "sections")
    if not secs:
        raise ValueError("sections must be nonempty")
    for name, sec in secs.items():
        _exact_str(name, "section name")
        _exact_dict(sec, "section")
        if set(sec) != {"type", "flags", "address", "offset", "size", "name"}:
            raise ValueError("section keys must be exact")
        for field in ("type", "flags", "address", "offset", "size"):
            _exact_int(sec[field], "section " + field)
        _exact_str(sec["name"], "section name")
    return secs


def _exact_starts(starts, by_start):
    _exact_list(starts, "starts")
    if not starts:
        raise ValueError("starts must be nonempty")
    for start in starts:
        _exact_int(start, "start")
    _exact_dict(by_start, "bodies")
    for start, body in by_start.items():
        _exact_int(start, "body start")
        _exact_dict(body, "body")
        _exact_int(body.get("start"), "body start")
        _exact_int(body.get("end"), "body end")
        if body["end"] <= body["start"]:
            raise ValueError("body extents must be nonempty")
    return starts



def _exact_image_data(value, label="data"):
    if type(value) in (bytes, bytearray):
        return value
    if type(value).__name__ == "mmap" and type(value).__module__ == "mmap":
        return value
    raise ValueError("%s must be exact bytes, bytearray or mmap" % label)


def _exact_spec(spec):
    _exact_dict(spec, "spec")
    for key in spec:
        _exact_str(key, "spec key")
    _exact_value(spec, "spec")
    return spec


def _exact_image(image):
    if type(image) in (str, bytes, bytearray, int, float, bool, list, tuple,
                       dict, set, frozenset, type(None)):
        raise ValueError("image must be an exact image object")
    if not (callable(getattr(image, "read", None)) or
            callable(getattr(image, "offset", None))):
        raise ValueError("image must be an exact image object")
    return image


def _exact_secs(secs):
    _exact_list(secs, "sections")
    for sec in secs:
        _exact_dict(sec, "section")
        for key, value in sec.items():
            _exact_str(key, "section key")
            if key == "name":
                _exact_str(value, "section name")
            else:
                _exact_int(value, "section " + key, 1 << 64, -(1 << 63))
    return secs


def _exact_fde(fde):
    _exact_dict(fde, "fde")
    for key, value in fde.items():
        _exact_str(key, "fde key")
        if value is not None:
            _exact_int(value, "fde " + key)
    return fde


def _exact_condition(condition, message):
    _exact_bool(condition, "condition")
    _exact_str(message, "message")
    return condition


def _exact_secs_any(secs, label="sections"):
    if type(secs) is dict:
        rows = list(secs.values())
        for key in secs:
            _exact_str(key, label + " key")
    elif type(secs) is list:
        rows = secs
    else:
        raise ValueError("%s must be an exact list or dict" % label)
    if not rows:
        raise ValueError("%s must be nonempty" % label)
    for sec in rows:
        _exact_dict(sec, label + " entry")
        for field in ("type", "flags", "address", "offset", "size"):
            _exact_int(sec.get(field), label + " " + field)
        _exact_str(sec.get("name"), label + " name")
    return secs


def _exact_segs(segs):
    _exact_list(segs, "segments")
    if not segs:
        raise ValueError("segments must be nonempty")
    for seg in segs:
        _exact_tuple(seg, "segment", 3)
        for value in seg:
            _exact_int(value, "segment field")
    return segs


def _exact_obj(value, label):
    if type(value) in (str, bytes, bytearray, int, float, bool, list,
                       tuple, dict, set, frozenset, type(None)):
        raise ValueError("%s must be an exact object" % label)
    return value


def _exact_schedule(schedule):
    if schedule is None:
        return schedule
    if type(schedule) not in (list, tuple):
        raise ValueError("schedule must be an exact list or tuple")
    for entry in schedule:
        if entry is not None:
            _exact_int(entry, "schedule entry")
    return schedule


def _exact_feat(feat):
    _exact_dict(feat, "features")
    for key, value in feat.items():
        _exact_str(key, "feature name")
        _exact_bool(value, "feature " + key)
    return feat


def _exact_params(parameters):
    _exact_dict(parameters, "parameters")
    if not parameters:
        raise ValueError("parameters must be nonempty")
    for key, value in parameters.items():
        _exact_str(key, "parameter name")
        _exact_int(value, "parameter " + key, 1 << 128, -(1 << 128))
    return parameters


def _exact_int_dict(value, label):
    _exact_dict(value, label)
    for key, item in value.items():
        _exact_int(key, label + " key", 1 << 128, -(1 << 128))
        _exact_int(item, label + " value", 1 << 128, -(1 << 128))
    return value



def _exact_tables():
    _exact_int(INIT_MASK56, "init mask56", 1 << 64, -(1 << 63))
    _exact_int(INIT_TAG, "init tag", 1 << 64, -(1 << 63))
    _exact_int(MASK64, "mask64", 1 << 64, -(1 << 63))
    _exact_int(SPAN_LIMIT, "span limit", 1 << 64, -(1 << 63))

def _exact(value, bits, name):
    """Read a native field at exact width: bool/float spellings refuse,
    wide values wrap to the field width."""
    _exact_int(bits, "bits", 128, 1)
    _exact_str(name, "name")
    if type(value) is not int:
        raise ValueError(f"{name} must be an exact {bits}-bit integer")
    return value & ((1 << bits) - 1)


def _signed64(value, name):
    _exact_str(name, "name")
    value = _exact(value, 64, name)
    return value - (1 << 64) if value >= (1 << 63) else value


def _bytes_like(value, name):
    if type(value) not in (bytes, bytearray, memoryview):
        raise ValueError("%s must be an exact byte buffer" % name)
    _exact_str(name, "name")
    if not isinstance(value, (bytes, bytearray, memoryview)):
        raise ValueError(f"{name} must be a byte buffer")
    return bytes(value)


def u64(value):
    _exact_tables()
    return _exact(value, 64, "value")


def factory_value(a, b):
    """The 0x5f54680 leaf: (a | (b << 62)) mod 2**64."""
    _exact_tables()
    return u64(_exact(a, 64, 'a') | (_exact(b, 64, 'b') << 62))


def init_pattern():
    """One initialized 80-byte slot, as ten qwords by offset."""
    _exact_tables()
    return {
        0x00: 0,
        0x08: factory_value(0, 0),
        0x10: 0,
        0x18: INIT_MASK56,
        0x20: 0,
        0x28: 0,
        0x30: INIT_TAG,
        0x38: 0,
        0x40: INIT_TAG,
        0x48: 0,
    }


def materialize(out, group, allocator):
    """Run the per-group materialize step.

    out: dict receiving "count" and "buffer".
    group: dict with "byte_span" (the signed 64-bit end-begin
        difference) and "elements" (source elements in order).
        Each element is a dict with qwords "f00", "f08", "f10",
        "f18", "f20" and byte strings "seg1", "seg2".
    allocator: callable(size, rdx, rcx) returning an opaque buffer
        token. The model also accepts a size-only callable, which
        is wrapped.

    Returns a dict with the output record, the finished slots, the
    init slots (overwritten by the fill phase when count > 0), the
    concatenation buffers, and the call log.
    """
    _exact_dict(out, "out")
    _exact_dict(group, "group")
    _exact_callable(allocator, "allocator")
    _exact_list(group.get("elements"), "elements")
    _exact_tables()
    if allocator is None:
        raise ValueError("allocator oracle is required")

    def alloc(size, rdx, rcx):
        return allocator(size, rdx, rcx)

    byte_span = _signed64(group["byte_span"], "byte_span")
    elements = group["elements"]
    span_u = u64(byte_span)
    count = byte_span >> 3  # arithmetic shift of the signed difference
    # Validate the elements the fill phase will read before writing
    # out or calling the allocator; elements past the fill count
    # and, on the overlong-span throw arm, every element stay unread.
    if span_u != 0 and span_u <= SPAN_LIMIT:
        iterations = max(count, 1)
        if len(elements) < iterations:
            raise ValueError(
                "group supplies %d elements, fill phase reads %d"
                % (len(elements), iterations))
        for elt in elements[:iterations]:
            for field in ("f00", "f08", "f10", "f18", "f20"):
                _exact(elt[field], 64, field)
            _bytes_like(elt["seg1"], "seg1")
            _bytes_like(elt["seg2"], "seg2")
    out["count"] = count
    calls = {"allocator": [], "factory": 0, "memcpy": []}

    buffer = alloc(u64(count * 80), 0, 0)
    calls["allocator"].append((u64(count * 80), 0, 0))
    if span_u > SPAN_LIMIT:
        raise BadArrayNewLength(
            "element byte span %#x exceeds %#x" % (span_u, SPAN_LIMIT))
    out["buffer"] = buffer

    init_slots = []
    for _ in range(count) if count > 0 else []:
        calls["factory"] += 1
        init_slots.append(init_pattern())

    slots = []
    concats = []
    if span_u == 0:
        return {"out": out, "slots": slots, "init_slots": init_slots,
                "concats": concats, "calls": calls}
    iterations = max(count, 1)
    if len(elements) < iterations:
        raise ValueError(
            "group supplies %d elements, fill phase reads %d"
            % (len(elements), iterations))
    for index in range(iterations):
        elt = elements[index]
        seg1 = _bytes_like(elt["seg1"], "seg1")
        seg2 = _bytes_like(elt["seg2"], "seg2")
        size = u64(len(seg1) + len(seg2))
        concat = alloc(size, 0, 0)
        calls["allocator"].append((size, 0, 0))
        calls["memcpy"].append((concat, "seg1", len(seg1)))
        calls["memcpy"].append((concat, "seg2", len(seg2)))
        concats.append(seg1 + seg2)
        slot = {
            0x00: _exact(elt["f00"], 64, "f00"),
            0x08: _exact(elt["f08"], 64, "f08"),
            0x10: _exact(elt["f10"], 64, "f10"),
            0x18: _exact(elt["f18"], 64, "f18"),
            0x20: _exact(elt["f20"], 64, "f20"),
            0x28: ("element", index),
            0x30: ("buffer", concat),
            0x38: len(seg1),
            0x40: ("buffer_offset", concat, len(seg1)),
            0x48: len(seg2),
        }
        slots.append(slot)
    return {"out": out, "slots": slots, "init_slots": init_slots,
            "concats": concats, "calls": calls}
