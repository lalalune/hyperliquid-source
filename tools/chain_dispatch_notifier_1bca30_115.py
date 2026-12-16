"""Model of node #115 routine 0x61bca30 (FDE 0x61bca30..0x61bcd5a)
and its expected-slot walker 0x5d4d490, ULEB128 encoder 0x61bd410 and
frame builder 0x61b1260.

The routine resolves a handler from a +0x20 chain, builds a message
from a runtime tag string, frames the handler's return value, and
delivers the frame through a virtual call.  Everything here is pinned
to the disassembly in
research/work-items/RE-001-chain-dispatch-notifier-1bca30-115/;
see that packet's README.md for the field map and the per-branch
derivation.  The model records an observable-effect trace instead of
touching real memory: handler selection, message bytes, frame bytes,
the delivery record and the frees are trace entries, in the order
the routine produces them.

Chain layout (subobject at rsi):
  +0x00  chain head pointer (links continue at link +0x20)
  +0x28  delivery-target object (vtable slot +0x10 is the deliver call)
Each link's handler is its vtable slot +0x98.  The global at
0x64ecf80 holds 0x5d4d490 after relocation (RELATIVE, addend
0x5d4d490); that is the expected slot value for the head link.

0x61bca30 walk rule (four comparisons, fifth link unconditional):
  slot(head) vs *(0x64ecf80); then slot(link k) vs slot(link k-1)
  for k = 1, 2, 3; the first mismatch selects that link; if all four
  comparisons pass, link 4 is selected.  The selected link's slot
  function is called with (link, rsi, rbx = &message); its return
  value is saved and framed.

0x5d4d490 walk rule (eight comparisons, ninth link unconditional):
  starts at *(rdi + 0x20); slot(link k) vs the previous slot for
  k = 1..8, the first comparison against *(0x64ecf80); the first
  mismatch tail-jumps to that link's slot; if all eight pass, the
  ninth link's slot is tail-jumped to.  No stack frame, no return.

Message (string at rsp+0x68):
  ULEB128(len(tag)) || tag bytes || LE32(8) || LE32(1)
  where tag is the BSS std::string at 0x6508800 (data +0x00,
  size +0x08); its bytes are not retained in the file, so callers
  supply the tag.  Each append requires its length to be at most
  0x3fffffffffffffff - size, else __throw_length_error.

Frame (0x61b1260, value block at rsp+0x50):
  raw 8 bytes of the return value || one flag byte (1) ||
  LE32(len(message)) || message bytes
  The flag byte is the value block's +0x08 byte, set to 1 by the
  routine; the message string fields are the block's +0x18/+0x20.

Delivery: virtual call slot +0x10 on the object at *(rsi + 0x28)
with (rdi = owner, rsi = that object, rdx = &{data, size} view of
the framed string).  The target is virtual and not pinned to one
address, so the model records the delivery as data.

Caller (FDE 0x61bcde0..0x61bcee4, sole call site 0x61bcebd):
  when *(rbx + 0x60) is non-null it writes the header (11, 0, 0)
  into the owner and skips the notify; when null it allocates a
  0x30-byte subobject, builds it with 0x61bc290, stores it at
  *(rbx + 0x60) with byte *(rbx + 0x68) = 1, then calls 0x61bca30
  exactly once and afterwards calls 0x60d52f0 on (rsi + 0x20).
"""

MAX_STRING = 0x3FFFFFFFFFFFFFFF
EXPECTED_SLOT = 0x5D4D490
TAG_GLOBAL = 0x6508800
EXPECTED_GLOBAL = 0x64ECF80
MASK64 = (1 << 64) - 1


class LengthError_(ValueError):
    """__throw_length_error (PLT 0x63f0de0)."""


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
    _exact_int(EXPECTED_GLOBAL, "expected global", 1 << 512, -(1 << 512))
    _exact_int(EXPECTED_SLOT, "expected slot", 1 << 512, -(1 << 512))
    _exact_int(MASK64, "mask64", 1 << 512, -(1 << 512))
    _exact_int(MAX_STRING, "max string", 1 << 512, -(1 << 512))
    _exact_int(TAG_GLOBAL, "tag global", 1 << 512, -(1 << 512))

def _qword(value, name):
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    _exact_str(name, "name")
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value & MASK64


def append_checked(size, add):
    """Mirror one length guard: the append is allowed exactly when
    add <= 0x3fffffffffffffff - size, else the length error fires."""
    _exact_int(size, "size", 1 << 512, -(1 << 512))
    _exact_int(add, "add", 1 << 512, -(1 << 512))
    if add > MAX_STRING - size:
        raise LengthError_("basic_string::append")
    return size + add


def uleb128_encode(value):
    """0x61bd410: ULEB128 of a u32 into the output, returns the bytes.
    1 byte to 0x7f, 2 to 0x3fff, 3 to 0x1fffff, 4 to 0xfffffff,
    5 above; the fifth byte holds value >> 28."""
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    if not 0 <= value <= 0xFFFFFFFF:
        raise ValueError("uleb128 input is a u32 (esi)")
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def build_message(tag):
    """0x61bca30 message phase: varint(len(tag)) || tag ||
    LE32(8) || LE32(1), with a length guard before each append."""
    if not isinstance(tag, (bytes, bytearray, memoryview)):
        raise ValueError("tag must be an exact byte buffer")
    _exact_tables()
    size = 0
    parts = []
    # 0x61bcb18 forwards r14d to the encoder. The append keeps r14.
    length = len(tag)
    encoded = uleb128_encode(length & 0xFFFFFFFF)
    size = append_checked(size, len(encoded))
    parts.append(encoded)
    size = append_checked(size, length)
    parts.append(tag)
    size = append_checked(size, 4)
    parts.append((8).to_bytes(4, "little"))
    size = append_checked(size, 4)
    parts.append((1).to_bytes(4, "little"))
    return b"".join(parts)


def build_frame(value, flag, message):
    """0x61b1260: raw 8 bytes of value || one flag byte ||
    LE32(len(message)) || message, with a length guard before
    each append."""
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    _exact_int(flag, "flag", 1 << 512, -(1 << 512))
    if not isinstance(message, (bytes, bytearray, memoryview)):
        raise ValueError("message must be an exact byte buffer")
    value = _qword(value, "frame value")
    if type(flag) is not int:
        raise ValueError("flag must be an exact integer")
    flag &= 0xFF
    size = 0
    parts = []
    raw = value.to_bytes(8, "little")
    size = append_checked(size, 8)
    parts.append(raw)
    size = append_checked(size, 1)
    parts.append(bytes([flag]))
    size = append_checked(size, 4)
    # 0x61b12fc stores eax. 0x61b131f reloads the full append size.
    parts.append((len(message) & 0xFFFFFFFF).to_bytes(4, "little"))
    size = append_checked(size, len(message))
    parts.append(message)
    return b"".join(parts)


def _select(slots, expected, comparisons):
    if type(slots) is bool or type(slots) is float or (isinstance(slots, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(slots) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("slots must be exact")
    _exact_int(expected, "expected", 1 << 512, -(1 << 512))
    _exact_int(comparisons, "comparisons", 1 << 512, -(1 << 512))
    previous = _qword(expected, "expected slot")
    for index in range(comparisons + 1):
        if index >= len(slots):
            raise ValueError("missing chain link %d" % index)
        slot = _qword(slots[index], "slot")
        if index == comparisons or slot != previous:
            # The mismatch paths use the register already loaded. The
            # final unconditional call/jump still reads the last slot.
            return index, slot
        previous = slot


def walk_chain(slots, expected=EXPECTED_SLOT):
    """0x61bca30 compares up to four slots starting at the head."""
    if type(slots) is bool or type(slots) is float or (isinstance(slots, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(slots) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("slots must be exact")
    _exact_int(expected, "expected", 1 << 512, -(1 << 512))
    return _select(slots, expected, 4)[0]


def walk_expected(slots, expected=EXPECTED_SLOT):
    """0x5d4d490 compares up to eight slots starting after the head."""
    if type(slots) is bool or type(slots) is float or (isinstance(slots, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(slots) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("slots must be exact")
    _exact_int(expected, "expected", 1 << 512, -(1 << 512))
    return _select(slots, expected, 8)[0]


def dispatch(chain_slots, tag, value, owner, target, flag=1,
             expected=EXPECTED_SLOT):
    """End-to-end trace of one 0x61bca30 call: select the handler
    link, build the message, frame the handler's return value, and
    record the delivery.  The slot-0x98 handler itself is virtual,
    so its return value is supplied as `value`."""
    if type(chain_slots) is bool or type(chain_slots) is float or (isinstance(chain_slots, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(chain_slots) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("chain_slots must be exact")
    if not isinstance(tag, (bytes, bytearray, memoryview)):
        raise ValueError("tag must be an exact byte buffer")
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    if owner is not None:
        _exact_str(owner, "owner")
    if target is not None:
        _exact_str(target, "target")
    _exact_int(flag, "flag", 1 << 512, -(1 << 512))
    _exact_int(expected, "expected", 1 << 512, -(1 << 512))
    _exact_tables()
    trace = []
    selected, slot = _select(chain_slots, expected, 4)
    trace.append(("select", selected, slot))
    message = build_message(tag)
    trace.append(("message", message))
    frame = build_frame(value, flag, message)
    trace.append(("frame", frame))
    trace.append(("deliver", owner, target,
                  {"data": frame, "size": len(frame)}))
    trace.append(("free", "message"))
    trace.append(("free", "frame"))
    trace.append(("return", owner))
    return trace


def caller_once(slot_present, chain_slots, tag, value, owner, target):
    """One call of the sole caller (FDE 0x61bcde0..0x61bcee4):
    with the slot present it writes the header and skips the
    notify; with the slot null it builds the subobject and then
    runs the dispatch above."""
    if type(slot_present) not in (int, bool):
        raise ValueError("slot_present must be an exact flag")
    if type(chain_slots) is bool or type(chain_slots) is float or (isinstance(chain_slots, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(chain_slots) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("chain_slots must be exact")
    if not isinstance(tag, (bytes, bytearray, memoryview)):
        raise ValueError("tag must be an exact byte buffer")
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    if owner is not None:
        _exact_str(owner, "owner")
    if target is not None:
        _exact_str(target, "target")
    _exact_tables()
    if slot_present:
        return [("header_write", owner, (11, 0, 0)),
                ("call_60d52f0",), ("return", owner)]
    trace = [("construct_subobject", 0x30),
             ("store_slot",), ("flag_byte", 1)]
    trace.extend(dispatch(chain_slots, tag, value, owner, target))
    trace.append(("call_60d52f0",))
    return trace
