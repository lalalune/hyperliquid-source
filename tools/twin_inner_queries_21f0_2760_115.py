"""Python model of the node #115 twin inner queries pinned by
RE-001-twin-inner-queries-21f0-2760-115.

Routines (node #115, work/hl-node-115.bin):
  * twin inner query, tag 5  0x61b21f0..0x61b2738
  * twin inner query, tag 6  0x61b2760..0x61b2ca8
  * throttle gate           0x61b1930..0x61b19e7
  * limit check             0x61b1910..0x61b192b
  * flag-bit setter         0x61b18b0..0x61b18c8
  * frame-and-deliver       0x61b1a10..0x61b1ac6
  * ULEB128 encoder         0x61bd410..0x61bd4e9
  * frame builder           0x61b1260..0x61b13a3

The twins are one routine compiled twice: the tag byte (0x5 or
0x6) is the only semantic difference. The gate decides whether a
message is built; the chain walk picks a handler; the message is
mask || LE32(u32) || length-prefixed pairs; the frame is the
handler return || tag || LE32(message length) || message, delivered
by the target's virtual slot +0x10. Virtual targets (slot +0x20,
slot +0x10, the handler slot +0x98) are injected as callables so
the behavior is testable without the target's vtables.
"""

import struct

WALKER = 0x5D4D490
TAG_MASK = {3: 0x02, 4: 0x01, 5: 0x04, 6: 0x08, 13: 0x10}
MAX_STRING = 0x3FFFFFFFFFFFFFFF
LENGTH_ERROR = "basic_string::append"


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
    _exact_str(LENGTH_ERROR, "length error")
    _exact_int(MAX_STRING, "max string", 1 << 512, -(1 << 512))
    _exact_dict(TAG_MASK, "tag mask")
    _exact_pinned(TAG_MASK, "tag mask")
    _exact_int(WALKER, "walker", 1 << 512, -(1 << 512))

def _exact(value, name, mask):
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    _exact_str(name, "name")
    _exact_int(mask, "mask", 1 << 512, -(1 << 512))
    # A native field read exactly: bool/float spellings never alias
    # (a float tag 5.0 previously matched TAG_MASK[5] by equality).
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value & mask


def _bytes_like(value, name):
    if type(value) not in (bytes, bytearray, memoryview):
        raise ValueError("value must be an exact byte buffer")
    _exact_str(name, "name")
    if not isinstance(value, (bytes, bytearray, memoryview)):
        raise ValueError("%s must be a byte buffer" % name)
    return bytes(value)


class LengthError(Exception):
    """Raised where the binary throws __throw_length_error."""


def uleb128(value):
    """The 0x61bd410 encoder: 1 byte to 0x7f, 2 to 0x3fff,
    3 to 0x1fffff, 4 to 0xfffffff, 5 above."""
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    # 0x61bd417 compares ESI with 0x7f and 0x61bd439 shifts ECX.
    value = _exact(value, "uleb128 value", 0xFFFFFFFF)
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def set_bit(mask, bit):
    """The 0x61b18b0 flag-bit setter: returns (new mask, changed),
    where changed is 1 exactly when the bit was clear before."""
    _exact_int(mask, "mask", 1 << 512, -(1 << 512))
    _exact_int(bit, "bit", 1 << 512, -(1 << 512))
    mask = _exact(mask, "flag mask", 0xFFFFFFFFFFFFFFFF)
    if type(bit) is not int:
        raise ValueError("flag bit must be an exact integer")
    new = (mask | (1 << bit)) & 0xFFFFFFFFFFFFFFFF
    return new, 1 if new != mask else 0


def check_append_room(size, needed):
    """The length guard every append in the twins and the frame
    builder applies: remaining capacity must exceed the needed
    length, else __throw_length_error("basic_string::append")."""
    _exact_int(size, "size", 1 << 512, -(1 << 512))
    _exact_int(needed, "needed", 1 << 512, -(1 << 512))
    size = _exact(size, "size", 0xFFFFFFFFFFFFFFFF)
    needed = _exact(needed, "needed", 0xFFFFFFFFFFFFFFFF)
    if MAX_STRING - size <= needed:
        raise LengthError(LENGTH_ERROR)


class Obj:
    """The obj the twins take in rsi: chain head at +0x00, limit
    at +0x08, throttle limit at +0x10, flag bits at +0x18,
    delivery target at +0x28, throttle counter at +0x30. The
    target's slot +0x20 is injected as `slot20`."""

    def __init__(self, chain_head, limit8, limit10, flags18,
                 target, slot20):
        if type(chain_head) not in (list, tuple):
            raise ValueError("chain_head must be an exact list or tuple")
        _exact_int(limit8, "limit8", 1 << 512, -(1 << 512))
        _exact_int(limit10, "limit10", 1 << 512, -(1 << 512))
        _exact_int(flags18, "flags18", 1 << 512, -(1 << 512))
        if type(target) is bool or type(target) is float or (isinstance(target, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(target) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("target must be exact")
        _exact_callable(slot20, "slot20")
        self.chain_head = chain_head
        self.limit8 = limit8
        self.limit10 = limit10
        self.flags18 = flags18
        self.target = target
        self.counter30 = 0
        self.slot20 = slot20


def limit_check(obj):
    """The 0x61b1910 limit check: 1 exactly when the limit at
    obj+0x08 is below the target slot +0x20 return (unsigned)."""
    _exact_obj(obj, "obj")
    limit = _exact(obj.limit8, "limit at +0x08", 0xFFFFFFFFFFFFFFFF)
    returned = _exact(obj.slot20(), "slot +0x20 return",
                      0xFFFFFFFFFFFFFFFF)
    return 1 if limit < returned else 0


def gate(obj, tag):
    """The 0x61b1930 throttle gate. Returns True exactly when the
    message must be built, False when the query must be skipped
    (and the out record zeroed). The gate mutates the throttle
    counter at obj+0x30 on the counter path."""
    _exact_obj(obj, "obj")
    _exact_int(tag, "tag", 1 << 512, -(1 << 512))
    tag = _exact(tag, "tag", 0xFF)
    if limit_check(obj):
        return False
    mask = TAG_MASK.get(tag)
    if mask is not None and _exact(
            obj.flags18, "flags at +0x18", 0xFFFFFFFFFFFFFFFF) & mask:
        return False
    # Validate the throttle fields before the counter store so a
    # refused spelling leaves obj+0x30 untouched.
    limit10 = _exact(obj.limit10, "limit at +0x10", 0xFFFFFFFFFFFFFFFF)
    counter = (_exact(obj.counter30, "counter at +0x30",
                      0xFFFFFFFFFFFFFFFF) + 1) & 0xFFFFFFFFFFFFFFFF
    obj.counter30 = counter
    if counter < limit10:
        return False
    obj.counter30 = 0
    return True


def pick_handler(links):
    """The chain walk: links are the vtable slot +0x98 values of
    the twelve links reachable via +0x20 from *(obj). Returns the
    index of the first link whose slot differs from the walker,
    or 11 when all eleven comparisons pass (the twelfth link's
    slot is then called unconditionally)."""
    if type(links) not in (list, tuple):
        raise ValueError("links must be an exact list or tuple")
    if len(links) < 12:
        raise ValueError("the walk needs twelve reachable links")
    for i in range(11):
        if _exact(links[i], "chain slot", 0xFFFFFFFFFFFFFFFF) != WALKER:
            return i
    return 11


def build_message(u32, pair_a, pair_b=None, pair_c=None):
    """The twins' message: mask8 || LE32(u32) || ULEB128(lenA) ||
    A || [ULEB128(lenB) || B] || [ULEB128(lenC) || C]. Each pair
    is (data bytes, length); a pair is present exactly when its
    length is nonzero. The mask has bits 4 and 5 always set, bit
    6 exactly when pair B is present, bit 7 exactly when pair C
    is present."""
    _exact_int(u32, "u32", 1 << 512, -(1 << 512))
    if type(pair_a) not in (list, tuple) or len(pair_a) != 2:
        raise ValueError("pair_a must be an exact pair")
    _exact_int(pair_a[1], "pair_a length", 1 << 512, -(1 << 512))
    if pair_a[1] != 0 and type(pair_a[0]) not in (bytes, bytearray, memoryview):
        raise ValueError("pair_a data must be an exact byte buffer")
    if pair_b is not None:
        if type(pair_b) not in (list, tuple) or len(pair_b) != 2:
            raise ValueError("pair_b must be an exact pair")
        _exact_int(pair_b[1], "pair_b length", 1 << 512, -(1 << 512))
        if pair_b[1] != 0 and type(pair_b[0]) not in (bytes, bytearray, memoryview):
            raise ValueError("pair_b data must be an exact byte buffer")
    if pair_c is not None:
        if type(pair_c) not in (list, tuple) or len(pair_c) != 2:
            raise ValueError("pair_c must be an exact pair")
        _exact_int(pair_c[1], "pair_c length", 1 << 512, -(1 << 512))
        if pair_c[1] != 0 and type(pair_c[0]) not in (bytes, bytearray, memoryview):
            raise ValueError("pair_c data must be an exact byte buffer")
    u32 = _exact(u32, "u32", 0xFFFFFFFF)
    # Validate every present pair before building: a pair's length
    # is a qword (bool/float spellings refuse, negative lengths
    # refuse as before) and its data a raw byte buffer. An absent
    # pair's data stays unread.
    pairs = []
    for pair in (pair_a, pair_b, pair_c):
        if pair is None:
            pairs.append(None)
            continue
        data, length = pair
        if type(length) is not int:
            raise ValueError("pair length must be an exact integer")
        if length < 0:
            raise ValueError("pair length must not be negative")
        if length == 0:
            pairs.append(None)
            continue
        data = _bytes_like(data, "pair data")
        if length > len(data):
            raise ValueError("pair length exceeds supplied data")
        pairs.append((data, length))
    pair_a, pair_b, pair_c = pairs
    mask = 0
    mask, _ = set_bit(mask, 4)
    mask, _ = set_bit(mask, 5)
    if pair_b is not None and pair_b[1] != 0:
        mask, _ = set_bit(mask, 6)
    if pair_c is not None and pair_c[1] != 0:
        mask, _ = set_bit(mask, 7)
    out = bytearray()
    check_append_room(len(out), 8)
    out += struct.pack("<Q", mask)
    check_append_room(len(out), 4)
    out += struct.pack("<I", u32 & 0xFFFFFFFF)
    for pair in (pair_a, pair_b, pair_c):
        if pair is None:
            continue
        data, length = pair
        encoded = uleb128(length)
        check_append_room(len(out), len(encoded))
        out += encoded
        check_append_room(len(out), length)
        out += data[:length]
    return bytes(out)


def frame(handler_return, tag, message):
    """The 0x61b1260 frame builder: raw8(return) || byte(tag) ||
    LE32(len(message)) || message."""
    _exact_int(handler_return, "handler_return", 1 << 512, -(1 << 512))
    _exact_int(tag, "tag", 1 << 512, -(1 << 512))
    if type(message) not in (bytes, bytearray, memoryview):
        raise ValueError("message must be an exact byte buffer")
    handler_return = _exact(handler_return, "handler return",
                            0xFFFFFFFFFFFFFFFF)
    tag = _exact(tag, "tag", 0xFF)
    message = _bytes_like(message, "message")
    out = bytearray()
    check_append_room(len(out), 8)
    out += struct.pack("<Q", handler_return)
    check_append_room(len(out), 1)
    out.append(tag)
    check_append_room(len(out), 4)
    out += struct.pack("<I", len(message))
    check_append_room(len(out), len(message))
    out += message
    return bytes(out)


def zero_out_record():
    """The out record the twins write on the gate-true path:
    u32 0 at +0x00, u16 0 at +0x04, qword 0 at +0x08."""
    return {"u32": 0, "u16": 0, "qword": 0}


def caller_out_copy(twin_out):
    """What the callers (0x5d55451 / 0x5d555b1) copy from the
    twin's out record into their own out: the u32 at +0x00 and
    the u16 at +0x04."""
    _exact_dict(twin_out, "twin_out")
    return (_exact(twin_out["u32"], "out u32", 0xFFFFFFFF),
            _exact(twin_out["u16"], "out u16", 0xFFFF))


def twin_query(obj, tag, u32, pair_a, pair_b=None, pair_c=None,
               handler=None, deliver=None):
    """One twin inner query end to end. `handler(link_index)`
    stands in for the chain-walk slot call and returns the
    handler's qword; `deliver(out, target, frame_bytes)` stands
    in for the target's virtual slot +0x10 and fills the out
    record. Returns (out record dict, frame bytes or None)."""
    _exact_obj(obj, "obj")
    _exact_int(tag, "tag", 1 << 512, -(1 << 512))
    _exact_int(u32, "u32", 1 << 512, -(1 << 512))
    if type(pair_a) not in (list, tuple) or len(pair_a) != 2:
        raise ValueError("pair_a must be an exact pair")
    _exact_int(pair_a[1], "pair_a length", 1 << 512, -(1 << 512))
    if pair_a[1] != 0 and type(pair_a[0]) not in (bytes, bytearray, memoryview):
        raise ValueError("pair_a data must be an exact byte buffer")
    if pair_b is not None:
        if type(pair_b) not in (list, tuple) or len(pair_b) != 2:
            raise ValueError("pair_b must be an exact pair")
        _exact_int(pair_b[1], "pair_b length", 1 << 512, -(1 << 512))
        if pair_b[1] != 0 and type(pair_b[0]) not in (bytes, bytearray, memoryview):
            raise ValueError("pair_b data must be an exact byte buffer")
    if pair_c is not None:
        if type(pair_c) not in (list, tuple) or len(pair_c) != 2:
            raise ValueError("pair_c must be an exact pair")
        _exact_int(pair_c[1], "pair_c length", 1 << 512, -(1 << 512))
        if pair_c[1] != 0 and type(pair_c[0]) not in (bytes, bytearray, memoryview):
            raise ValueError("pair_c data must be an exact byte buffer")
    if handler is not None:
        _exact_callable(handler, "handler")
    if deliver is not None:
        _exact_callable(deliver, "deliver")
    _exact_tables()
    out = zero_out_record()
    if not gate(obj, tag):
        return out, None
    index = pick_handler(obj.chain_head)
    value = handler(index)
    message = build_message(u32, pair_a, pair_b, pair_c)
    framed = frame(value, tag, message)
    deliver(out, obj.target, framed)
    return out, framed
