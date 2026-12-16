"""Model of the RE-001 type-22 apply delegate and serializer helper (node #115).

Pinned against node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Evidence packet: research/work-items/RE-001-type22-delegates-115/
(whole-function objdump excerpts + semantic records.json + verify.py).

Pinned semantics
----------------
* 0x609a740 (type-22 apply delegate, sole caller 0x609b80f inside
  apply-created 0x609b700): resolves the target field from the record
  offset (+0x00) and flags (+0xb0), copies the 0x50-byte ConfigOptions,
  then dispatches on record flags bit 0x100 and ConfigOptions+0x04.
* 0x60971c0 (serializer helper): calls the object's vtable slot 12
  (0x609de80) and braces the result when it contains '='.
* 0x609de80 (vtable slot 12): emits
  [rcx-arg] + "id" + "=" + id + [ConfigOptions+0x08] + [nested options]
  when ConfigOptions+0x28 != 1, the id is non-empty, and the nested
  options are non-empty; otherwise the bare id.
* 0x61d1390 ends_with, 0x61d13e0 starts_with: the string predicates
  the delegate uses for the ".id" suffix and key comparisons.
* Status: code 0 = kOk; code 4 = kInvalidArgument with the prefix
  "Option not changeable: " (literal 0x4341c2).
"""
from __future__ import annotations

ARTIFACT_SHA256 = (
    "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
)
DEREF_FLAG_MASK = 0x200 | 0x400 | 0x800
FLAG_0X100 = 0x100
NOT_CHANGEABLE_PREFIX = "Option not changeable: "

# Pinned addresses (node #115).
DELEGATE = 0x609A740
SERIALIZER_HELPER = 0x60971C0
SLOT12 = 0x609DE80
GET_ID = 0x5D32A30
SLOT10_CORE = 0x60986B0
ENDS_WITH = 0x61D1390
STRING_COMPARE = 0x61D13E0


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
    _exact_str(ARTIFACT_SHA256, "artifact sha256")
    _exact_int(DELEGATE, "delegate", 1 << 512, -(1 << 512))
    _exact_int(DEREF_FLAG_MASK, "deref flag mask", 1 << 512, -(1 << 512))
    _exact_int(ENDS_WITH, "ends with", 1 << 512, -(1 << 512))
    _exact_int(FLAG_0X100, "flag 0x100", 1 << 512, -(1 << 512))
    _exact_int(GET_ID, "get id", 1 << 512, -(1 << 512))
    _exact_str(NOT_CHANGEABLE_PREFIX, "not changeable prefix")
    _exact_int(SERIALIZER_HELPER, "serializer helper", 1 << 512, -(1 << 512))
    _exact_int(SLOT10_CORE, "slot10 core", 1 << 512, -(1 << 512))
    _exact_int(SLOT12, "slot12", 1 << 512, -(1 << 512))
    _exact_int(STRING_COMPARE, "string compare", 1 << 512, -(1 << 512))

def _exact(value, name, mask=(1 << 64) - 1):
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    _exact_str(name, "name")
    _exact_int(mask, "mask", 1 << 512, -(1 << 512))
    # A native field read exactly: bool/float spellings never
    # alias, wide values wrap to the field width.
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value & mask


def _bytes_like(value, name):
    if type(value) not in (str, bytes, bytearray, memoryview):
        raise ValueError("value must be exact text or bytes-like")
    _exact_str(name, "name")
    if isinstance(value, str):
        try:
            return value.encode("utf-8")
        except UnicodeEncodeError:
            raise ValueError("%s must be encodable text" % name)
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)
    if isinstance(value, memoryview):
        return value.tobytes()
    raise ValueError("%s must be text or a bytes-like buffer" % name)


def _text(value, name):
    _exact_str(value, "value")
    _exact_str(name, "name")
    if type(value) is not str:
        raise ValueError("%s must be exact text" % name)
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        raise ValueError("%s must be exact text" % name)
    return value


def resolve_field(store, base, offset, flags):
    """Resolve the delegate's target: base + record offset, deref once when
    any of record flags 0x200/0x400/0x800 is set (0x609a740, 0x609a7a6-0x609a7b7).

    ``store`` maps a field address to the pointer it holds; ``base`` None
    (null options-base) yields a null target. When no deref bit is set the
    field address itself is the target.
    """
    _exact_dict(store, "store")
    if base is not None:
        _exact_int(base, "base", 1 << 512, -(1 << 512))
    _exact_int(offset, "offset", 1 << 512, -(1 << 512))
    _exact_int(flags, "flags", 1 << 512, -(1 << 512))
    # Offset/flags are dwords, read even on the null-base arm so
    # a malformed spelling refuses the same way either way.
    offset = _exact(offset, "record offset", 0xFFFFFFFF)
    flags = _exact(flags, "record flags", 0xFFFFFFFF)
    if base is None:
        return None
    base = _exact(base, "options base")
    if base == 0:
        return None
    signed_offset = (offset ^ 0x80000000) - 0x80000000
    addr = (base + signed_offset) & ((1 << 64) - 1)
    if flags & DEREF_FLAG_MASK:
        return store[addr]
    return addr


def ends_with(haystack, suffix):
    """0x61d1390: haystack.size() >= suffix.size() and the tail bytes match."""
    if type(haystack) not in (str, bytes, bytearray, memoryview):
        raise ValueError("haystack must be exact text or bytes-like")
    if type(suffix) not in (str, bytes, bytearray, memoryview):
        raise ValueError("suffix must be exact text or bytes-like")
    haystack = _bytes_like(haystack, "haystack")
    suffix = _bytes_like(suffix, "suffix")
    if len(haystack) < len(suffix):
        return False
    return haystack.endswith(suffix)


def string_compare(a, b):
    """Historical label for 0x61d13e0, a boolean starts-with predicate.

    It compares the shorter byte span, then accepts only when b fits in a.
    Text inputs denote their UTF-8 bytes; bytes inputs preserve arbitrary data.
    """
    if type(a) not in (str, bytes, bytearray, memoryview):
        raise ValueError("a must be exact text or bytes-like")
    if type(b) not in (str, bytes, bytearray, memoryview):
        raise ValueError("b must be exact text or bytes-like")
    return _bytes_like(a, "a").startswith(_bytes_like(b, "b"))


def slot12_emit(rcx_arg, obj_id, delimiter, nested_options, config_plus28):
    """0x609de80: the shared nested-Configurable serializer.

    ``delimiter`` is the ConfigOptions+0x08 string; ``nested_options`` is
    the 0x60985e0 output. The long emission happens only when
    config+0x28 != 1, the id is non-empty, and the nested options are
    non-empty; otherwise the bare id is returned.
    """
    _exact_str(rcx_arg, "rcx_arg")
    _exact_str(obj_id, "obj_id")
    _exact_str(delimiter, "delimiter")
    _exact_str(nested_options, "nested_options")
    _exact_int(config_plus28, "config_plus28", 1 << 512, -(1 << 512))
    # config+0x28 is read at qword width (unlike the +0x04 dword):
    # a wide spelling such as (1 << 32) | 1 is not 1.
    # obj_id is read on both arms; the long-arm texts only there.
    obj_id = _text(obj_id, "object id")
    if _exact(config_plus28, "config +0x28") != 1 and obj_id \
            and nested_options:
        return (_text(rcx_arg, "rcx arg") + "id" + "=" + obj_id
                + _text(delimiter, "delimiter")
                + _text(nested_options, "nested options"))
    return obj_id


def brace_wrap(options):
    """0x60971c0: empty output or no '=' -> verbatim; otherwise
    '{' + output + '}'."""
    _exact_str(options, "options")
    options = _text(options, "options")
    if not options or "=" not in options:
        return options
    return "{" + options + "}"


def status_ok():
    """0x609a740 @ 0x609aacf: Status code 0, empty message."""
    return (0, "")


def status_not_changeable(name):
    """0x609a740 @ 0x609ae22 / 0x609b217: Status ctor 0x61cf670, code 4
    (kInvalidArgument), message prefix + the option name."""
    _exact_str(name, "name")
    return (4, NOT_CHANGEABLE_PREFIX + _text(name, "name"))


def delegate_decision(*, flags, config_plus4, name, remaining_key, value,
                      target_id, target_is_null=False):
    """Select a local outcome or unresolved callee boundary in 0x609a740.

    The resolved field target controls the null test. Virtual dispatch assumes
    valid receiver objects and normal returns. Callee outcomes remain delegated.
    """
    _exact_int(flags, "flags", 1 << 512, -(1 << 512))
    _exact_int(config_plus4, "config_plus4", 1 << 512, -(1 << 512))
    _exact_str(name, "name")
    _exact_str(remaining_key, "remaining_key")
    _exact_str(value, "value")
    _exact_str(target_id, "target_id")
    _exact_bool(target_is_null, "target_is_null")
    _exact_tables()
    flags = _exact(flags, "record flags", 0xFFFFFFFF)
    config_plus4 = _exact(config_plus4, "config +0x04", 0xFFFFFFFF)
    name = _text(name, "name")
    remaining_key = _text(remaining_key, "remaining key")
    value = _text(value, "value")
    target_id = _text(target_id, "target id")
    if type(target_is_null) is not bool:
        raise ValueError("target_is_null must be an exact bool")
    if flags & FLAG_0X100 or config_plus4 == 0:
        if remaining_key == name or remaining_key == "id" or ends_with(name, ".id"):
            return ("configure_slot10", (name, remaining_key, value))
        if not value:
            return ("ok", status_ok())
        if target_is_null or not string_compare(remaining_key, target_id + "."):
            return ("configure_slot10", (name, remaining_key, value))
        if "=" in value:
            return ("set_via_equals", (name, value))
        return ("forward_no_equals", (name, value))
    if target_is_null:
        if not value:
            return ("ok", status_ok())
        return ("error", status_not_changeable(name))
    if ends_with(name, ".id"):
        if value == target_id:
            return ("ok", status_ok())
        return ("error", status_not_changeable(name))
    if remaining_key == name or remaining_key == "id":
        return ("configure_by_id", (name, value))
    return ("forward_no_equals", (name, value))
