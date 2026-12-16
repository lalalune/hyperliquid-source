"""Model of node #115 routine 0x5a01110: checked power-of-ten
scale select.

Pinned from the digest-verified node #115 binary
(SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).

The routine takes three arguments: an object pointer in rdi, a
value in rsi, and a reference in rdx. It returns one power of
ten in rax. End to end, in order:

1. Scale cascade on the reference (rdx). The result is
   10 ** max(0, digits - 5), where digits is the decimal digit
   count of the reference (the reference 0 yields 1). The binary
   computes it with a literal cascade: direct compares against
   10**5 .. 10**9, shift-based band checks for 10**10 .. 10**13
   (the value shifted right by 10..13 compared against
   9765625, 48828125, 244140625, 1220703125), compares against
   10**14 - 1 and 10**15 - 1 whose successor values are taken
   with an increment, and direct compares against 10**16 ..
   10**19 where the 10**18 band reuses the 10**14 - 1 constant
   through a cmovb before the same increment. pow10_scale()
   below transcribes that cascade instruction by instruction;
   the tests prove it equal to the closed form on every band
   boundary and on random inputs.

2. Checked decomposition of the value (rsi). The binary divides
   the value by 10000 with the magic multiplier
   0x346dc5d63886594b: the quotient is the 128-bit product
   shifted right by 75, the remainder is value - quotient*10000.
   It then compares the quotient against the qword at object
   +0x50 and the remainder against the qword at object +0x10:
   - if the quotient differs from *(object +0x50), or the
     remainder is not strictly below *(object +0x10), the
     routine calls the panic shim at 0x1680c10 (reached through
     the relocated slot at 0x64df830) with rdi pointing at the
     static location record at 0x64768a8. That shim panics with
     the message "called `Option::unwrap()` on a `None` value"
     at l1/src/perp_meta.rs:163:38 and never returns.
   The model raises Panic with that message and location.

3. Table byte. Only on the checked path, the binary reads the
   byte at *(object +0x8) + remainder*32 + 0x1d: a table of
   32-byte entries indexed by the remainder, the byte at offset
   0x1d of the entry. If that byte is 7 or more, the routine
   calls the panic shim at 0x1681e40 (through the relocated
   slot at 0x64df848) with rdi pointing at the static location
   record at 0x6478258. That shim panics with the message
   "attempt to subtract with overflow" at
   l1/src/perp_meta.rs:287:28 and never returns. The model
   raises Panic with that message and location.

4. Result. With the byte b in 0..6, the binary computes
   10 ** (6 - b) by exponentiation by squaring over the bits of
   6 - b (x10 for bit 0, x100 for bit 1, x10000 for bit 2, with
   early exits) and returns min(cascade, 10 ** (6 - b)): the
   final combine is a cmovb after cmp cascade-candidate, which
   keeps the smaller of the two powers.

NOT modelled: what the object, its table, or its fields denote
beyond the pinned offsets; what the callers do with the result;
the panic runtime past the two shims' pinned entry behaviour
(the unwrap shim forwards through 0x1680e60, which rewrites the
message length len -> 2*len + 1 before calling the payload
builder at 0x1680e80; the subtract-overflow shim passes the
pre-encoded length 2*33 + 1 = 67 for its 33-byte message
directly). A null object pointer or a table pointer that does
not cover the remainder's entry faults in the binary on the
same reads; the model takes the table byte through a caller
supplied lookup and does not invent table contents.
"""

ROUTINE = 0x5A01110
ROUTINE_FDE = (0x5A01110, 0x5A0130B)
ROUTINE_SIZE = 507

TABLE_POINTER_OFFSET = 0x8
BOUND_OFFSET = 0x10
QUOTIENT_OFFSET = 0x50
ENTRY_STRIDE = 32
BYTE_OFFSET = 0x1D

DIVISOR = 10000
DIV_MAGIC = 0x346DC5D63886594B
DIV_SHIFT = 75

UNWRAP_SLOT = 0x64DF830
UNWRAP_SHIM = 0x1680C10
UNWRAP_ENCODE_SLOT = 0x64DF730
UNWRAP_ENCODE = 0x1680E60
UNWIND_BUILDER = 0x1680E80
UNWIND_SLOT = 0x64DF6B8
UNWRAP_LOCATION_RECORD = 0x64768A8
UNWRAP_MESSAGE_ADDRESS = 0x46E992
UNWRAP_MESSAGE = "called `Option::unwrap()` on a `None` value"
UNWRAP_FILE = "l1/src/perp_meta.rs"
UNWRAP_LINE = 163
UNWRAP_COL = 38

SUB_SLOT = 0x64DF848
SUB_SHIM = 0x1681E40
SUB_LOCATION_RECORD = 0x6478258
SUB_MESSAGE_ADDRESS = 0x46EB80
SUB_MESSAGE = "attempt to subtract with overflow"
SUB_FILE = "l1/src/perp_meta.rs"
SUB_LINE = 287
SUB_COL = 28

FILE_STRING_ADDRESS = 0x437DF7

MASK64 = 0xFFFFFFFFFFFFFFFF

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
        if not -(1 << 512) <= value <= (1 << 512):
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
    _exact_int(BOUND_OFFSET, "bound offset", 1 << 512, -(1 << 512))
    _exact_int(BYTE_OFFSET, "byte offset", 1 << 512, -(1 << 512))
    _exact_int(DIVISOR, "divisor", 1 << 512, -(1 << 512))
    _exact_int(DIV_MAGIC, "div magic", 1 << 512, -(1 << 512))
    _exact_int(DIV_SHIFT, "div shift", 1 << 512, -(1 << 512))
    _exact_int(ENTRY_STRIDE, "entry stride", 1 << 512, -(1 << 512))
    _exact_int(FILE_STRING_ADDRESS, "file string address", 1 << 512, -(1 << 512))
    _exact_int(MASK64, "mask64", 1 << 512, -(1 << 512))
    _exact_int(QUOTIENT_OFFSET, "quotient offset", 1 << 512, -(1 << 512))
    _exact_int(ROUTINE, "routine", 1 << 512, -(1 << 512))
    _exact_tuple(ROUTINE_FDE, "routine fde")
    _exact_pinned(ROUTINE_FDE, "routine fde")
    _exact_int(ROUTINE_SIZE, "routine size", 1 << 512, -(1 << 512))
    _exact_int(SUB_COL, "sub col", 1 << 512, -(1 << 512))
    _exact_str(SUB_FILE, "sub file")
    _exact_int(SUB_LINE, "sub line", 1 << 512, -(1 << 512))
    _exact_int(SUB_LOCATION_RECORD, "sub location record", 1 << 512, -(1 << 512))
    _exact_str(SUB_MESSAGE, "sub message")
    _exact_int(SUB_MESSAGE_ADDRESS, "sub message address", 1 << 512, -(1 << 512))
    _exact_int(SUB_SHIM, "sub shim", 1 << 512, -(1 << 512))
    _exact_int(SUB_SLOT, "sub slot", 1 << 512, -(1 << 512))
    _exact_int(TABLE_POINTER_OFFSET, "table pointer offset", 1 << 512, -(1 << 512))
    _exact_int(UNWIND_BUILDER, "unwind builder", 1 << 512, -(1 << 512))
    _exact_int(UNWIND_SLOT, "unwind slot", 1 << 512, -(1 << 512))
    _exact_int(UNWRAP_COL, "unwrap col", 1 << 512, -(1 << 512))
    _exact_int(UNWRAP_ENCODE, "unwrap encode", 1 << 512, -(1 << 512))
    _exact_int(UNWRAP_ENCODE_SLOT, "unwrap encode slot", 1 << 512, -(1 << 512))
    _exact_str(UNWRAP_FILE, "unwrap file")
    _exact_int(UNWRAP_LINE, "unwrap line", 1 << 512, -(1 << 512))
    _exact_int(UNWRAP_LOCATION_RECORD, "unwrap location record", 1 << 512, -(1 << 512))
    _exact_str(UNWRAP_MESSAGE, "unwrap message")
    _exact_int(UNWRAP_MESSAGE_ADDRESS, "unwrap message address", 1 << 512, -(1 << 512))
    _exact_int(UNWRAP_SHIM, "unwrap shim", 1 << 512, -(1 << 512))
    _exact_int(UNWRAP_SLOT, "unwrap slot", 1 << 512, -(1 << 512))

def _exact(value, bits, name):
    """Read a native field at exact width: bool/float spellings refuse,
    wide values wrap to the field width."""
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    _exact_int(bits, "bits", 1 << 512, -(1 << 512))
    _exact_str(name, "name")
    if type(value) is not int:
        raise ValueError(f"{name} must be an exact {bits}-bit integer")
    return value & ((1 << bits) - 1)


class Panic(Exception):
    """A non-returning panic exit of the routine. Carries the
    pinned message and the source location the binary passes."""

    def __init__(self, message, file, line, col):
        _exact_str(message, "message")
        _exact_str(file, "file")
        _exact_int(line, "line", 1 << 512, -(1 << 512))
        _exact_int(col, "col", 1 << 512, -(1 << 512))
        super().__init__(message)
        self.message = message
        self.file = file
        self.line = line
        self.col = col


def pow10_scale(reference):
    """Transcription of the cascade at 0x5a01110..0x5a01263.

    Returns 10 ** max(0, digits - 5) for the decimal digit count
    of reference; the tests prove the closed form against this
    transcription. All arithmetic is on unsigned 64-bit values.
    """
    _exact_int(reference, "reference", 1 << 512, -(1 << 512))
    _exact_tables()
    x = _exact(reference, 64, 'reference')
    ecx = 1
    if x < 100000:
        return ecx
    ecx = 10
    if x < 1000000:
        return ecx
    ecx = 100
    if x < 10000000:
        return ecx
    ecx = 1000
    if x < 100000000:
        return ecx
    ecx = 10000
    if x < 1000000000:
        return ecx
    rax = x >> 10
    ecx = 100000
    if rax < 9765625:
        return ecx
    rax = x >> 11
    ecx = 1000000
    if rax < 48828125:
        return ecx
    rax = x >> 12
    ecx = 10000000
    if rax < 244140625:
        return ecx
    rax = x >> 13
    ecx = 100000000
    if rax < 1220703125:
        return ecx
    rax = 99999999999999  # 0x5af3107a3fff = 10**14 - 1
    ecx = 1000000000
    if x <= rax:
        return ecx
    rcx = 999999999999999  # 0x38d7ea4c67fff = 10**15 - 1
    if x <= rcx:
        return 9999999999 + 1  # 0x2540be3ff + 1 = 10**10
    if x < 10000000000000000:  # 0x2386f26fc10000 = 10**16
        return 99999999999 + 1  # 0x174876e7ff + 1 = 10**11
    if x < 100000000000000000:  # 0x16345785d8a0000 = 10**17
        return 999999999999 + 1  # 0xe8d4a50fff + 1 = 10**12
    if x < 1000000000000000000:  # 0xde0b6b3a7640000 = 10**18
        return 9999999999999 + 1  # 0x9184e729fff + 1 = 10**13
    if x < 10000000000000000000:  # 0x8ac7230489e80000 = 10**19
        rcx = rax  # cmovb: rcx = 10**14 - 1
    return rcx + 1


def pow10_scale_closed(reference):
    """Closed form of pow10_scale: 10 ** max(0, digits - 5)."""
    _exact_int(reference, "reference", 1 << 512, -(1 << 512))
    x = _exact(reference, 64, 'reference')
    digits = len(str(x))
    return 10 ** max(0, digits - 5)


def divmod_10000(value):
    """The binary's magic division by 10000: the quotient is
    (value * 0x346dc5d63886594b) >> 75 over the 128-bit product,
    the remainder is value - quotient * 10000."""
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    x = _exact(value, 64, 'value')
    quotient = (x * DIV_MAGIC) >> DIV_SHIFT
    return quotient, x - quotient * DIVISOR


class ScaleObject:
    """The routine's object, folded to the three things the
    binary reads: the expected quotient at +0x50, the remainder
    bound at +0x10, and a table-byte lookup standing in for the
    table pointer at +0x8 (entry stride 32, byte at +0x1d). The
    lookup is only consulted on the checked path, exactly like
    the binary's read."""

    def __init__(self, quotient, bound, table_byte):
        _exact_int(quotient, "quotient", 1 << 512, -(1 << 512))
        _exact_int(bound, "bound", 1 << 512, -(1 << 512))
        _exact_callable(table_byte, "table_byte")
        self.quotient = _exact(quotient, 64, "quotient")
        self.bound = _exact(bound, 64, "bound")
        self.table_byte = table_byte


def pow10_scale_select(obj, value, reference):
    """Run the pinned behaviour. Returns the selected power of
    ten, or raises Panic on either non-returning exit."""
    _exact_obj(obj, "obj")
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    _exact_tables()
    if obj is None:
        raise ValueError("null object pointer")
    # reference is consumed only by the final pow10_scale call,
    # so it is validated there: a quotient/bound mismatch (or a
    # bad value) panics/refuses first, as in the binary.
    quotient, remainder = divmod_10000(value)
    # Re-read the object qwords at native width (they may have been
    # mutated since construction) before the checked compare.
    if quotient != _exact(obj.quotient, 64, "quotient") \
            or remainder >= _exact(obj.bound, 64, "bound"):
        raise Panic(UNWRAP_MESSAGE, UNWRAP_FILE, UNWRAP_LINE,
                    UNWRAP_COL)
    byte = _exact(obj.table_byte(remainder), 8, 'table byte')
    if byte >= 7:
        raise Panic(SUB_MESSAGE, SUB_FILE, SUB_LINE, SUB_COL)
    return min(pow10_scale(reference), 10 ** (6 - byte))
