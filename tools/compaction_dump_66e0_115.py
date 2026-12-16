#!/usr/bin/env python3
"""Model of the node #115 compaction-stats dump routine 0x5ef66e0.

The routine (RE-001, work item RE-001-compaction-dump-66e0-115) builds the
whole compaction-stats dump end-to-end and appends it to an output
string: a "Level" header row, one data row per level (plus a "Sum" row),
an "Int" aggregate row, a "Priority" header row, one data row per
priority, blob totals, uptime, flush/addfile lines, cumulative and
interval compaction lines, the "Write Stall" block from sibling
0x5ef6280, and the stats-snapshot consumer block.  The per-level rows
come from the filler 0x5ef1fa0 and the data-row formatter 0x5eed6f0,
modelled in tools/compaction_consumer_a010_115.py and
tools/compaction_data_row_115.py; this module models only the dump
routine's own logic: the label builders, the filler accumulation and
skip rule, the aggregate row, the blob/uptime/flush/addfile/compaction
lines, the stall block, and the update-branch stores.

The decimal conversion (digit-pair table, divide-by-100 and digit-count
dispatch) is the same code as the db-stats consumer
(tools/snapshot_consumer_97b0_115.py, PR #3145): the dump routine's
"L<i>" builder reuses the same thirteen .rodata chunks
(0x451750, 0x453230, 0x456910, 0x453e00, 0x451db0, 0x452ba0, 0x455590,
0x456240, 0x456920, 0x4528d0, 0x456250, 0x453240, 0x454870).

Every u64 -> double conversion in the binary uses the high-bit fixup
(t = (v >> 1) | (v & 1); convert t; double it) when the sign bit is
set; u64_to_double below is that conversion.
"""

MASK64 = (1 << 64) - 1
MAGIC100 = 0x28F5C28F5C28F5C3
MAGIC10000 = 0x346DC5D63886594B

# The two-digit table the binary builds on the stack from thirteen
# .rodata chunks (see the module docstring); verify.py checks the
# binary's chunks assemble to this.
DIGIT_TABLE = b"".join(("%02d" % i).encode("ascii") for i in range(100))

# Priority names assigned by priority_name 0x5fcebc0 (rodata literals
# 0x44fd1a "Bottom", 0x43a5d9 "Low", 0x4409fd "High", 0x4487bb "User",
# 0x432082 "Invalid").
PRIORITY_NAMES = ("Bottom", "Low", "High", "User")

# 192-byte level struct: i64 paddq lanes, a u64 scalar, an i32 scalar,
# then i32 paddd lanes.  Bytes 0xbc..0xbf are not touched by the
# accumulation (the last paddd lane ends at 0xbc).
I64_LANES = (0x00, 0x10, 0x20, 0x30, 0x40, 0x50)
U64_SCALAR = 0x60
I32_SCALAR = 0x68
I32_LANES = (0x6C, 0x7C, 0x8C, 0x9C, 0xAC)
STRUCT_SIZE = 192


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
    _exact_bytes(DIGIT_TABLE, "digit table")
    _exact_tuple(I32_LANES, "i32 lanes")
    _exact_pinned(I32_LANES, "i32 lanes")
    _exact_int(I32_SCALAR, "i32 scalar", 1 << 512, -(1 << 512))
    _exact_tuple(I64_LANES, "i64 lanes")
    _exact_pinned(I64_LANES, "i64 lanes")
    _exact_int(MAGIC100, "magic100", 1 << 512, -(1 << 512))
    _exact_int(MAGIC10000, "magic10000", 1 << 512, -(1 << 512))
    _exact_int(MASK64, "mask64", 1 << 512, -(1 << 512))
    _exact_tuple(PRIORITY_NAMES, "priority names")
    _exact_pinned(PRIORITY_NAMES, "priority names")
    _exact_int(STRUCT_SIZE, "struct size", 1 << 512, -(1 << 512))
    _exact_int(U64_SCALAR, "u64 scalar", 1 << 512, -(1 << 512))

def u64(v):
    _exact_int(v, "v", 1 << 512, -(1 << 512))
    return v & MASK64


def i64(v):
    _exact_int(v, "v", 1 << 512, -(1 << 512))
    v &= MASK64
    return v - (1 << 64) if v >> 63 else v


def u64_to_double(v):
    """The binary's u64 -> double fixup (used whenever the high bit is set)."""
    _exact_int(v, "v", 1 << 512, -(1 << 512))
    v &= MASK64
    if v >> 63:
        t = (v >> 1) | (v & 1)
        return float(t) * 2.0
    return float(v)


def div100(v):
    """Literal emulation of the binary's divide-by-100 step."""
    _exact_int(v, "v", 1 << 512, -(1 << 512))
    hi = (((v >> 2) * MAGIC100) & ((1 << 128) - 1)) >> 64
    q = hi >> 2
    rem = v - 20 * ((hi & ~3) + (hi >> 2))
    return q, rem


def digit_count(v):
    """Literal emulation of the binary's digit-count dispatch."""
    _exact_int(v, "v", 1 << 512, -(1 << 512))
    if v <= 9:
        return 1
    if v <= 99:
        return 2
    if v <= 999:
        return 3
    if v <= 9999:
        return 4
    n = 1
    cur = v
    while True:
        q = ((cur * MAGIC10000) & ((1 << 128) - 1)) >> 75
        prev = cur
        cur = q
        eax = n
        n += 4
        if prev <= 99999:
            return n
        if prev <= 999999:
            return eax + 5
        if prev <= 9999999:
            return eax + 6
        if prev <= 99999999:
            return eax + 7


def to_decimal(v):
    """Literal emulation of the binary's u64 -> decimal string."""
    _exact_int(v, "v", 1 << 512, -(1 << 512))
    v &= MASK64
    if v <= 9:
        return chr(ord("0") + v)
    if v <= 99:
        return DIGIT_TABLE[2 * v:2 * v + 2].decode("ascii")
    digits = ["0"] * digit_count(v)
    pos = len(digits)
    while v >= 100:
        v, rem = div100(v)
        pos -= 2
        digits[pos:pos + 2] = DIGIT_TABLE[2 * rem:2 * rem + 2].decode("ascii")
    if v >= 10:
        pos -= 2
        digits[pos:pos + 2] = DIGIT_TABLE[2 * v:2 * v + 2].decode("ascii")
    else:
        pos -= 1
        digits[pos] = chr(ord("0") + v)
    return "".join(digits)


def level_label(index):
    """The "L<i>" label the dump routine builds for level index."""
    _exact_int(index, "index", 1 << 512, -(1 << 512))
    return "L" + to_decimal(index)


def priority_name(index):
    """The priority name assigned by priority_name 0x5fcebc0."""
    _exact_int(index, "index", 1 << 512, -(1 << 512))
    if 0 <= index <= 3:
        return PRIORITY_NAMES[index]
    return "Invalid"


def priority_count(begin, end):
    """Number of 192-byte priority structs in [begin, end)."""
    _exact_int(begin, "begin", 1 << 512, -(1 << 512))
    _exact_int(end, "end", 1 << 512, -(1 << 512))
    return (end - begin) // STRUCT_SIZE


def filler_skip(first16_zero, elem_count):
    """The filler's skip rule: skip a level whose first 16 bytes are
    both zero AND whose element count is 0.  (Its elem/flagged counts
    still join the Sum totals; its S and dense do not.)"""
    if type(first16_zero) not in (int, bool):
        raise ValueError("first16_zero must be an exact flag")
    _exact_int(elem_count, "elem_count", 1 << 512, -(1 << 512))
    return bool(first16_zero) and elem_count == 0


def _add_i64(buf, off, value):
    if type(buf) is not bytearray:
        raise ValueError("buf must be an exact bytearray")
    _exact_int(off, "off", 1 << 512, -(1 << 512))
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    cur = int.from_bytes(buf[off:off + 8], "little", signed=True)
    buf[off:off + 8] = ((cur + value) & MASK64).to_bytes(8, "little")


def _add_i32(buf, off, value):
    if type(buf) is not bytearray:
        raise ValueError("buf must be an exact bytearray")
    _exact_int(off, "off", 1 << 512, -(1 << 512))
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    cur = int.from_bytes(buf[off:off + 4], "little", signed=True)
    buf[off:off + 4] = ((cur + value) & 0xFFFFFFFF).to_bytes(4, "little")


def accumulate_192(dst, src):
    """Lane-wise accumulation of one 192-byte level struct into dst
    (the filler's snapshot accumulation; dst and src are bytearrays of
    192 bytes).  Returns dst."""
    if type(dst) is not bytearray:
        raise ValueError("dst must be an exact bytearray")
    if type(src) not in (bytes, bytearray, memoryview):
        raise ValueError("src must be an exact byte buffer")
    for off in I64_LANES:
        for lane in (off, off + 8):
            _add_i64(dst, lane, i64(int.from_bytes(src[lane:lane + 8], "little")))
    _add_i64(dst, U64_SCALAR,
             i64(int.from_bytes(src[U64_SCALAR:U64_SCALAR + 8], "little")))
    _add_i32(dst, I32_SCALAR,
             int.from_bytes(src[I32_SCALAR:I32_SCALAR + 4], "little", signed=True))
    for off in I32_LANES:
        for lane in (off, off + 4, off + 8, off + 12):
            _add_i32(dst, lane,
                     int.from_bytes(src[lane:lane + 4], "little", signed=True))
    return dst


def diff_192(cur, prev):
    """Lane-wise difference of two 192-byte structs (the "Int" row's
    aggregate: current snapshot minus the previous snapshot)."""
    if type(cur) not in (bytes, bytearray, memoryview):
        raise ValueError("cur must be an exact byte buffer")
    if type(prev) not in (bytes, bytearray, memoryview):
        raise ValueError("prev must be an exact byte buffer")
    out = bytearray(STRUCT_SIZE)
    for off in I64_LANES:
        for lane in (off, off + 8):
            a = int.from_bytes(cur[lane:lane + 8], "little", signed=True)
            b = int.from_bytes(prev[lane:lane + 8], "little", signed=True)
            out[lane:lane + 8] = ((a - b) & MASK64).to_bytes(8, "little")
    a = int.from_bytes(cur[U64_SCALAR:U64_SCALAR + 8], "little", signed=True)
    b = int.from_bytes(prev[U64_SCALAR:U64_SCALAR + 8], "little", signed=True)
    out[U64_SCALAR:U64_SCALAR + 8] = ((a - b) & MASK64).to_bytes(8, "little")
    a = int.from_bytes(cur[I32_SCALAR:I32_SCALAR + 4], "little", signed=True)
    b = int.from_bytes(prev[I32_SCALAR:I32_SCALAR + 4], "little", signed=True)
    out[I32_SCALAR:I32_SCALAR + 4] = ((a - b) & 0xFFFFFFFF).to_bytes(4, "little")
    for off in I32_LANES:
        for lane in (off, off + 4, off + 8, off + 12):
            a = int.from_bytes(cur[lane:lane + 4], "little", signed=True)
            b = int.from_bytes(prev[lane:lane + 4], "little", signed=True)
            out[lane:lane + 4] = ((a - b) & 0xFFFFFFFF).to_bytes(4, "little")
    return bytes(out)


def struct_i64(buf, off):
    if type(buf) not in (bytes, bytearray, memoryview):
        raise ValueError("buf must be an exact byte buffer")
    _exact_int(off, "off", 1 << 512, -(1 << 512))
    return int.from_bytes(buf[off:off + 8], "little", signed=True)


def sum_s(elements):
    """The filler's S_i: sum over the non-null elements of a level's
    vector of *(element + 0x10) as i64.  elements is a list of
    (is_null, value_at_plus_0x10)."""
    if type(elements) not in (list, tuple):
        raise ValueError("elements must be an exact list or tuple")
    total = 0
    for is_null, value in elements:
        if not is_null:
            total = (total + value) & MASK64
    return i64(total)


def ratio_for_level(level, index, owner_flush_cum, owner_addfile_cum):
    """The filler's per-level ratio.

    CORRECTED vs open PR #3164 (which claims "0.0 for level 0"): the
    level-0 denominator is owner+0x90 + owner+0x98, not zero.  The
    branch at filler 0x5ef22a2 only skips reloading the denominator
    from L+0x20+L+0x10; the division still runs when the owner sum is
    nonzero.  For level i != 0 the denominator is L+0x20+L+0x10.
    The numerator is L+0x30+L+0x28 in both cases; 0.0 when the
    denominator is 0.
    """
    if type(level) not in (dict, bytes, bytearray, memoryview):
        raise ValueError("level must be an exact level record")
    _exact_int(index, "index", 1 << 512, -(1 << 512))
    _exact_int(owner_flush_cum, "owner_flush_cum", 1 << 512, -(1 << 512))
    _exact_int(owner_addfile_cum, "owner_addfile_cum", 1 << 512, -(1 << 512))
    numer = u64(struct_i64(level, 0x30) + struct_i64(level, 0x28))
    if index == 0:
        denom = u64(owner_flush_cum + owner_addfile_cum)
    else:
        denom = u64(struct_i64(level, 0x20) + struct_i64(level, 0x10))
    if denom == 0:
        return 0.0
    return u64_to_double(numer) / u64_to_double(denom)


def sum_ratio(snapshot, owner_flush_cum, owner_addfile_cum):
    """The filler's Sum-node ratio: (snap+0x30+snap+0x28) /
    (owner+0x90+owner+0x98), or 0.0 when that sum is 0."""
    if type(snapshot) not in (dict, bytes, bytearray, memoryview):
        raise ValueError("snapshot must be an exact level record")
    _exact_int(owner_flush_cum, "owner_flush_cum", 1 << 512, -(1 << 512))
    _exact_int(owner_addfile_cum, "owner_addfile_cum", 1 << 512, -(1 << 512))
    numer = u64(struct_i64(snapshot, 0x30) + struct_i64(snapshot, 0x28))
    denom = u64(owner_flush_cum + owner_addfile_cum)
    if denom == 0:
        return 0.0
    return u64_to_double(numer) / u64_to_double(denom)


def aggregate_ratio(agg, flush_interval, addfile_interval):
    """The "Int" row's ratio: (agg+0x30+agg+0x28) /
    (1 + flush_interval + addfile_interval).  The denominator is
    always >= 1, so there is no zero guard here."""
    if type(agg) not in (bytes, bytearray, memoryview):
        raise ValueError("agg must be an exact byte buffer")
    _exact_int(flush_interval, "flush_interval", 1 << 512, -(1 << 512))
    _exact_int(addfile_interval, "addfile_interval", 1 << 512, -(1 << 512))
    numer = u64(struct_i64(agg, 0x30) + struct_i64(agg, 0x28))
    denom = u64(1 + flush_interval + addfile_interval)
    return u64_to_double(numer) / u64_to_double(denom)


def blob_line(count, total, garbage):
    """The blob totals line (format 0x957c88):
    "\\nBlob file count: %zu, total size: %.1f GB, garbage size: %.1f GB,
    space amp: %.1f\\n\\n".  space amp is total/(total-garbage) when
    garbage < total, else 0.0."""
    _exact_int(count, "count", 1 << 512, -(1 << 512))
    _exact_int(total, "total", 1 << 512, -(1 << 512))
    _exact_int(garbage, "garbage", 1 << 512, -(1 << 512))
    _exact_tables()
    total_gb = u64_to_double(total) * 2.0 ** -30
    garbage_gb = u64_to_double(garbage) * 2.0 ** -30
    if garbage < total:
        space_amp = u64_to_double(total) / u64_to_double(total - garbage)
    else:
        space_amp = 0.0
    return ("\nBlob file count: %d, total size: %.1f GB, "
            "garbage size: %.1f GB, space amp: %.1f\n\n"
            % (count, total_gb, garbage_gb, space_amp))


def uptime_line(now_us, prev_total_us, owner700):
    """The uptime line (format 0x9621a8):
    "Uptime(secs): %.1f total, %.1f interval\\n".  total_secs is
    (now - prev_total) / 1e6; interval_secs is total_secs - owner+0x700."""
    _exact_int(now_us, "now_us", 1 << 512, -(1 << 512))
    _exact_int(prev_total_us, "prev_total_us", 1 << 512, -(1 << 512))
    _exact_float(owner700, "owner700")
    total_secs = i64(now_us - prev_total_us) / 1e6
    interval_secs = total_secs - owner700
    return "Uptime(secs): %.1f total, %.1f interval\n" % (total_secs, interval_secs)


def flush_line(cum, prev):
    """The flush line (format 0x95a548):
    "Flush(GB): cumulative %.3f, interval %.3f\\n"."""
    _exact_int(cum, "cum", 1 << 512, -(1 << 512))
    _exact_int(prev, "prev", 1 << 512, -(1 << 512))
    return ("Flush(GB): cumulative %.3f, interval %.3f\n"
            % (u64_to_double(cum) * 2.0 ** -30,
               u64_to_double(u64(cum - prev)) * 2.0 ** -30))


def addfile_gb_line(cum, prev):
    """The AddFile(GB) line (format 0x9661b0)."""
    _exact_int(cum, "cum", 1 << 512, -(1 << 512))
    _exact_int(prev, "prev", 1 << 512, -(1 << 512))
    return ("AddFile(GB): cumulative %.3f, interval %.3f\n"
            % (u64_to_double(cum) * 2.0 ** -30,
               u64_to_double(u64(cum - prev)) * 2.0 ** -30))


def addfile_count_line(kind, cum, prev):
    """The AddFile(Total Files) / (L0 Files) / (Keys) lines
    (formats 0x964030, 0x95cf78, 0x9590d0):
    "AddFile(<kind>): cumulative %lu, interval %lu\\n".  The interval
    is a u64 subtraction, so it wraps when cum < prev."""
    _exact_str(kind, "kind")
    _exact_int(cum, "cum", 1 << 512, -(1 << 512))
    _exact_int(prev, "prev", 1 << 512, -(1 << 512))
    return ("AddFile(%s): cumulative %d, interval %d\n"
            % (kind, u64(cum), u64(cum - prev)))


def compaction_lines(write_total, read_total, secs_total, uptime_total,
                     write_prev, read_prev, secs_prev, interval_secs):
    """The cumulative and interval compaction lines (formats 0x964aa8
    and 0x964b10).  Each MB/s divisor is max(uptime, 0.001): when the
    uptime is below 0.001 the binary divides by 0.001 instead."""
    _exact_int(write_total, "write_total", 1 << 512, -(1 << 512))
    _exact_int(read_total, "read_total", 1 << 512, -(1 << 512))
    _exact_int(secs_total, "secs_total", 1 << 512, -(1 << 512))
    _exact_float(uptime_total, "uptime_total")
    _exact_int(write_prev, "write_prev", 1 << 512, -(1 << 512))
    _exact_int(read_prev, "read_prev", 1 << 512, -(1 << 512))
    _exact_int(secs_prev, "secs_prev", 1 << 512, -(1 << 512))
    _exact_float(interval_secs, "interval_secs")
    _exact_tables()
    cum_div = uptime_total if uptime_total >= 0.001 else 0.001
    int_div = interval_secs if interval_secs >= 0.001 else 0.001
    cumulative = ("Cumulative compaction: %.2f GB write, %.2f MB/s write, "
                  "%.2f GB read, %.2f MB/s read, %.1f seconds\n"
                  % (u64_to_double(write_total) * 2.0 ** -30,
                     (u64_to_double(write_total) * 2.0 ** -20) / cum_div,
                     u64_to_double(read_total) * 2.0 ** -30,
                     (u64_to_double(read_total) * 2.0 ** -20) / cum_div,
                     secs_total / 1e6))
    interval = ("Interval compaction: %.2f GB write, %.2f MB/s write, "
                "%.2f GB read, %.2f MB/s read, %.1f seconds\n"
                % (u64_to_double(u64(write_total - write_prev)) * 2.0 ** -30,
                   (u64_to_double(u64(write_total - write_prev)) * 2.0 ** -20) / int_div,
                   u64_to_double(u64(read_total - read_prev)) * 2.0 ** -30,
                   (u64_to_double(u64(read_total - read_prev)) * 2.0 ** -20) / int_div,
                   i64(secs_total - secs_prev) / 1e6))
    return cumulative, interval


def parse_u64(text):
    """The decimal-string -> u64 parser 0x61d1540 (strtoull base 10
    semantics on the well-formed path): leading whitespace and an
    optional sign are skipped, digits are consumed, no digits yields 0,
    overflow clamps to 2^64-1."""
    _exact_str(text, "text")
    _exact_tables()
    i = 0
    n = len(text)
    while i < n and text[i] in " \t\n\v\f\r":
        i += 1
    sign = 1
    if i < n and text[i] in "+-":
        if text[i] == "-":
            sign = -1
        i += 1
    value = 0
    any_digit = False
    while i < n and text[i].isdigit():
        any_digit = True
        value = value * 10 + (ord(text[i]) - ord("0"))
        if value > MASK64:
            value = MASK64
            while i < n and text[i].isdigit():
                i += 1
            break
        i += 1
    if not any_digit:
        return 0
    if sign < 0:
        return (-value) & MASK64
    return value


def stall_sum(stops_text, delays_text):
    """The stall total: parse_u64("total-stops") + parse_u64("total-delays")."""
    _exact_str(stops_text, "stops_text")
    _exact_str(delays_text, "delays_text")
    return u64(parse_u64(stops_text) + parse_u64(delays_text))


def stall_interval_line(total, prev):
    """The sibling 0x5ef6280 interval line, appended only when the
    stall total is nonzero: "interval: <total - prev> total count\\n"."""
    _exact_int(total, "total", 1 << 512, -(1 << 512))
    _exact_int(prev, "prev", 1 << 512, -(1 << 512))
    if total == 0:
        return ""
    return "interval: %d total count\n" % u64(total - prev)
