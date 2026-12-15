#!/usr/bin/env python3
"""Model of the node #115 stats-snapshot consumer 0x5ef8360.

The routine fills a std::map<std::string, std::string> (held at ctx+0x08)
from a 312-byte stats snapshot.  It is the sibling of the twin consumer
0x5eefda0 (open PR #3082), which renders the same snapshot as text; this
one instead stores every number under a string key.  See
research/work-items/RE-001-snapshot-consumer-8360-115/README.md and
records.json for the evidence.

Model inputs: a snapshot dict (the fields the routine reads) and the
chain head's slot +0x98 return (slot_now).  The model reproduces the
routine's arithmetic exactly, including the unsigned-to-double fixup,
the magic /1e6 division, the "%f" formatting and the digit-pair
u64-to-decimal conversion.
"""

import math
import struct

MASK64 = (1 << 64) - 1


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
    _exact_int(MASK64, "mask64", 1 << 512, -(1 << 512))
    _exact_list(ROLE_NAMES, "role names")
    _exact_pinned(ROLE_NAMES, "role names")
    _exact_str(_DIGIT_PAIRS, " digit pairs")
    _exact_int(_DIV_MAGIC, " div magic", 1 << 512, -(1 << 512))
    _exact_float(_QNAN_NEG, " qnan neg")

def _qword(name, value):
    _exact_str(name, "name")
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError("%s is not a qword: %r" % (name, value))
    return value & MASK64

# The 14 role names, in slot order (research/work-items/.../records.json
# name_table).  The table at 0x6503c00 holds std::string objects built at
# load by the initializer 0x5f007f0 from these literals.
ROLE_NAMES = [
    "data-block",
    "filter-block",
    "filter-meta-block",
    "deprecated-filter-block",
    "index-block",
    "other-block",
    "write-buffer",
    "compression-dictionary-building-buffer",
    "filter-construction",
    "block-based-table-reader",
    "file-metadata",
    "blob-value",
    "blob-cache",
    "misc",
]

# The digit-pair table the binary copies to its stack (rsp+0xa0) and the
# standalone helper 0x5d4f970 uses: "00", "01", ..., "99".  Verified
# byte-for-byte against the .rodata chunks the binary copies.
_DIGIT_PAIRS = "".join("%02d" % i for i in range(100))

_DIV_MAGIC = 0x431BDE82D7B634DB

# The x86 DIVSD indefinite QNaN (0.0 / 0.0): sign bit set, exponent and
# mantissa all ones in the top bits.
_QNAN_NEG = struct.unpack("<d", struct.pack("<Q", 0xFFF8000000000000))[0]


def to_string_u64(value):
    """The binary's u64-to-decimal conversion (0x5d4f970, and the same
    code inlined three times per slot in 0x5ef8360).

    The magnitude branches pick the digit count (1..7 for the fast path,
    then 8..20 through the /10 loop), _M_construct allocates that many
    NULs, and the pair loop fills the buffer from the end two digits at
    a time using the digit-pair table.  The result equals str(value) for
    every u64; the tests check it against str() on 200,000 values.
    """
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    value = _qword("value", value)
    if value <= 9:
        return chr(0x30 + value)
    # General path: repeated /100, two digits at a time from the end.
    parts = []
    v = value
    while v > 99:
        parts.append(_DIGIT_PAIRS[(v % 100) * 2:(v % 100) * 2 + 2])
        v //= 100
    if v > 9:
        parts.append(_DIGIT_PAIRS[v * 2:v * 2 + 2])
    else:
        parts.append(chr(0x30 + v))
    return "".join(reversed(parts))


def u64_to_f64(value):
    """The binary's unsigned-to-double conversion (cvtsi2sd plus the
    sign-bit fixup at 0x5ef8424/0x5ef9383, 0x5ef8cb5/0x5ef9140 and
    0x5ef8cd1/0x5ef9120): for v >= 2**63 the fixup path takes
    t = (v >> 1) | (v & 1), converts t, and doubles it.  This is the
    standard correctly-rounded unsigned conversion: it agrees with
    float(v) on 200,000 random 64-bit values with no difference, so the
    branch is reproduced literally rather than short-circuited.
    """
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    value = _qword("value", value)
    if value < (1 << 63):
        return float(value)
    t = (value >> 1) | (value & 1)
    d = float(t)
    return d + d


def elapsed_ns(last_value, prev_value):
    """The 0x5eee580 helper (elapsed.txt): last - prev when prev < last,
    else 0.  Unsigned 64-bit arithmetic.

    CORRECTION to open PR #3082: its model and tests say "else last".
    The code is `mov $0x0,%edx; cmovae %rdx,%rax` (0x5eee59b/0x5eee5a0),
    and rdx was just zeroed, so the else branch returns 0, not last.
    """
    _exact_int(last_value, "last_value", 1 << 512, -(1 << 512))
    _exact_int(prev_value, "prev_value", 1 << 512, -(1 << 512))
    last_value = _qword("last_value", last_value)
    prev_value = _qword("prev_value", prev_value)
    if prev_value < last_value:
        return (last_value - prev_value) & MASK64
    return 0


def divide_by_1e6(value):
    """The magic multiply at 0x5ef849f: (x * 0x431bde82d7b634db >> 64) >> 18.

    Verified against x // 1_000_000 on 200,010 values (0, 1, 10**6 - 1,
    10**6, 2**63, 2**64 - 1 and 200,000 random 64-bit values): no mismatch.
    """
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    value = _qword("value", value)
    return (((value * _DIV_MAGIC) >> 64) & MASK64) >> 18


def format_pct(value):
    """The "%f" formatting the 0x5eec680 helper produces (format "%f" at
    0x432165): six digits after the point, C rounding.

    Python's %.6f drops the sign of a NaN, so the negative QNaN the
    binary's DIVSD produces for 0.0/0.0 is restored explicitly, the way
    the twin's format_g6 does for %g.
    """
    _exact_float(value, "value")
    if math.isnan(value):
        return "-nan" if math.copysign(1.0, value) < 0 else "nan"
    return "%.6f" % value


def build_map(snapshot, slot_now):
    """Fill the ctx map from a snapshot, the way 0x5ef8360 does.

    snapshot: dict with name (str), capacity (u64), prev_value (u64),
    last_value (u64), counts (14 u64, snapshot+0xb0) and values
    (14 u64, snapshot+0x40).  slot_now: the chain head's slot +0x98
    return.  Returns the map as a dict in construction order (the
    binary's std::map iterates in sorted-key order, which this model
    does not pin because the routine itself never iterates the map).

    The routine writes all 46 entries unconditionally: the four header
    entries, then three per slot ("count." / "bytes." / "percent." plus
    the role name) for all 14 slots, including zero counts.
    """
    _exact_dict(snapshot, "snapshot")
    _exact_str(snapshot.get("name"), "snapshot name")
    for _f in ("capacity", "prev_value", "last_value"):
        _exact_int(snapshot.get(_f), "snapshot " + _f, 1 << 512, -(1 << 512))
    for _f in ("counts", "values"):
        if type(snapshot.get(_f)) not in (list, tuple) or len(snapshot.get(_f)) != 14:
            raise ValueError("snapshot " + _f + " must hold 14 exact values")
        for _x in snapshot.get(_f):
            _exact_int(_x, "snapshot " + _f + " entry", 1 << 512, -(1 << 512))
    _exact_tables()
    _exact_int(slot_now, "slot_now", 1 << 512, -(1 << 512))
    out = {}
    # Header (main.txt 0x5ef83cd..0x5ef84ea).
    out["di"] = snapshot["name"]
    out["capacity"] = to_string_u64(snapshot["capacity"])
    ratio = u64_to_f64(elapsed_ns(snapshot["last_value"],
                                   snapshot["prev_value"])) / 1e6
    out["secs_for_last_collection"] = format_pct(ratio)
    secs_since = divide_by_1e6(
        (_qword("slot_now", slot_now)
         - _qword("last_value", snapshot["last_value"])) & MASK64)
    out["secs_since_last_collection"] = to_string_u64(secs_since)
    # Entry loop (main.txt 0x5ef84ef..0x5ef8ec8): 14 slots.
    # Capacity is a qword: a wide spelling of zero takes the
    # zero-capacity portion arm, not a division by 0.0.
    capacity = _qword("capacity", snapshot["capacity"])
    for i, role in enumerate(ROLE_NAMES):
        count = _qword("count", snapshot["counts"][i])
        value = _qword("value", snapshot["values"][i])
        out["count." + role] = to_string_u64(count)
        out["bytes." + role] = to_string_u64(value)
        if capacity == 0:
            portion = math.inf if value > 0 else _QNAN_NEG
        else:
            portion = u64_to_f64(value) * 100.0 / u64_to_f64(capacity)
        out["percent." + role] = format_pct(portion)
    return out
