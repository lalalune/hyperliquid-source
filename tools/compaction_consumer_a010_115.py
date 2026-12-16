"""Python model of node #115 routines 0x5efa010 (main), 0x5ef1fa0 (filler),
0x5ef1630 (metric insert) and 0x5ef5d40 (summary consumer) (RE-001 work
item).

Behaviour (see research/work-items/RE-001-compaction-consumer-a010-115/):
the main routine takes (owner, out_map).  It calls the filler, which
builds an outer map<std::map<int, std::map<int, double>>> keyed by level
marker (one entry per level plus a "Sum" entry with key -1) whose inner
maps hold 21 per-level compaction metrics (ids 1..21, inserted by
0x5ef1630), then walks the outer map and writes, for every (level,
metric) pair, out["compaction." + label + "." + name] = "%f" % value,
where label is "Sum" for marker -1 else "L" + decimal(marker) and name
is the metric's internal name from the global pair map at 0x6503a00
(keys 1..21, built by the static initializer 0x5efbd80).  It then calls
the summary consumer 0x5ef5d40, which writes seven further entries
(three tag-selected counters plus two ongoing-compaction counters and
the total-stops / total-delays aggregates) as decimal strings.

The decimal conversion is emulated literally from the binary: the
digit-count dispatch, the divide-by-100 magic (0x28f5c28f5c28f5c3) with
the (hi & ~3) + (hi >> 2) adjustment, and the two-digit table (the same
table and magics the summary consumer's own u64->string helper 0x5d4f970
uses).  The u64-to-double conversion is emulated literally too (the
(v >> 1) | (v & 1) fixup, convert, double).  Both are tested against
Python's own str() / float() on large random samples.
"""

import math

MASK64 = (1 << 64) - 1
MASK32 = (1 << 32) - 1
MAGIC100 = 0x28F5C28F5C28F5C3
MAGIC10000 = 0x346DC5D63886594B
K2_30 = 9.313225746154785e-10  # 2**-30, .rodata 0x459c48
K2_20 = 9.5367431640625e-07    # 2**-20, .rodata 0x459638
ONE_MILLION = 1000000.0        # .rodata 0x4599a0

# The global pair map at 0x6503a00: std::map<int, std::pair<std::string,
# std::string>>, keys 1..21, built by the static initializer 0x5efbd80
# (see derive_names.py in the packet).  The main routine reads the FIRST
# string (the internal name) through map::at; the sibling formatter
# 0x5eedda0 reads the SECOND string (the display name) for its columns.
PAIR_TABLE = [
    (1, "NumFiles", "Files"),
    (2, "CompactedFiles", "CompactedFiles"),
    (3, "SizeBytes", "Size"),
    (4, "Score", "Score"),
    (5, "ReadGB", "Read(GB)"),
    (6, "RnGB", "Rn(GB)"),
    (7, "Rnp1GB", "Rnp1(GB)"),
    (8, "WriteGB", "Write(GB)"),
    (9, "WnewGB", "Wnew(GB)"),
    (10, "MovedGB", "Moved(GB)"),
    (11, "WriteAmp", "W-Amp"),
    (12, "ReadMBps", "Rd(MB/s)"),
    (13, "WriteMBps", "Wr(MB/s)"),
    (14, "CompSec", "Comp(sec)"),
    (15, "CompMergeCPU", "CompMergeCPU(sec)"),
    (16, "CompCount", "Comp(cnt)"),
    (17, "AvgSec", "Avg(sec)"),
    (18, "KeyIn", "KeyIn"),
    (19, "KeyDrop", "KeyDrop"),
    (20, "RblobGB", "Rblob(GB)"),
    (21, "WblobGB", "Wblob(GB)"),
]
PAIR_FIRST = {k: first for k, first, _ in PAIR_TABLE}
PAIR_SECOND = {k: second for k, _, second in PAIR_TABLE}

# The two-digit table the binary builds on the stack from thirteen
# .rodata chunks (0x451750, 0x453230, 0x456910, 0x453e00, 0x451db0,
# 0x452ba0, 0x455590, 0x456240, 0x456920, 0x4528d0, 0x456250, 0x453240,
# 0x454870); verify.py checks the binary's chunks assemble to this.
DIGIT_TABLE = b"".join(("%02d" % i).encode("ascii") for i in range(100))

# Level-struct fields used by the metric insert, by offset from the
# struct base (owner+0x138 + level*0xc0).  The snapshot accumulates the
# same fields lane-wise (paddq for the i64 lanes, paddd for the i32 at
# +0x68); the model keeps the snapshot as a dict of the same shape.
LEVEL_FIELDS = ("f00", "f08", "f10", "f18", "f20", "f28", "f30", "f38",
                "f50", "f58", "f60", "f68")
I32_FIELDS = ("f68",)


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
    _exact_tuple(I32_FIELDS, "i32 fields")
    _exact_pinned(I32_FIELDS, "i32 fields")
    _exact_float(K2_20, "k2 20")
    _exact_float(K2_30, "k2 30")
    _exact_tuple(LEVEL_FIELDS, "level fields")
    _exact_pinned(LEVEL_FIELDS, "level fields")
    _exact_int(MAGIC100, "magic100", 1 << 512, -(1 << 512))
    _exact_int(MAGIC10000, "magic10000", 1 << 512, -(1 << 512))
    _exact_int(MASK32, "mask32", 1 << 512, -(1 << 512))
    _exact_int(MASK64, "mask64", 1 << 512, -(1 << 512))
    _exact_float(ONE_MILLION, "one million")
    _exact_dict(PAIR_FIRST, "pair first")
    _exact_pinned(PAIR_FIRST, "pair first")
    _exact_dict(PAIR_SECOND, "pair second")
    _exact_pinned(PAIR_SECOND, "pair second")
    _exact_list(PAIR_TABLE, "pair table")
    _exact_pinned(PAIR_TABLE, "pair table")

def s32(v):
    """Interpret the low 32 bits as a signed 32-bit int."""
    _exact_int(v, "v", 1 << 512, -(1 << 512))
    v &= MASK32
    return v - (1 << 32) if v >= (1 << 31) else v


def s64(v):
    """Interpret the low 64 bits as a signed 64-bit int."""
    _exact_int(v, "v", 1 << 512, -(1 << 512))
    v &= MASK64
    return v - (1 << 64) if v >= (1 << 63) else v


def div100(v):
    """Literal emulation of the binary's divide-by-100 step.

    hi = ((v >> 2) * MAGIC100) >> 64; q = hi >> 2;
    rem = v - 20 * ((hi & ~3) + (hi >> 2)).  Returns (q, rem).
    """
    _exact_int(v, "v", 1 << 512, -(1 << 512))
    hi = (((v >> 2) * MAGIC100) & ((1 << 128) - 1)) >> 64
    q = hi >> 2
    rem = v - 20 * ((hi & ~3) + (hi >> 2))
    return q, rem


def digit_count(v):
    """Literal emulation of the binary's digit-count dispatch.

    Thresholds 9/99/999/9999, then repeated divide-by-10000 steps
    (magic 0x346dc5d63886594b, >> 75) adding 4 per step, with the
    999999/9999999/99999999 cut-offs adding 5/6/7 to the running count.
    """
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
    """Literal emulation of the binary's u64 -> decimal string.

    Small values take the direct paths (1 digit written outright, 2
    digits from the table); larger values run the divide-by-100 loop
    writing digit pairs from the end of the buffer backwards, then the
    leading one or two digits.
    """
    _exact_int(v, "v", 1 << 512, -(1 << 512))
    v &= MASK64
    if v <= 9:
        return chr(ord("0") + v)
    if v <= 99:
        return DIGIT_TABLE[2 * v:2 * v + 2].decode("ascii")
    n = digit_count(v)
    buf = bytearray(n)
    idx = n - 1
    cur = v
    while True:
        q, rem = div100(cur)
        buf[idx] = DIGIT_TABLE[2 * rem + 1]
        buf[idx - 1] = DIGIT_TABLE[2 * rem]
        idx -= 2
        pre = cur
        cur = q
        if pre <= 9999:
            break
    if pre > 999:
        buf[0] = DIGIT_TABLE[2 * cur]
        buf[1] = DIGIT_TABLE[2 * cur + 1]
    else:
        buf[0] = ord("0") + cur
    return buf.decode("ascii")


def u64_to_double(v):
    """Literal emulation of the binary's unsigned u64 -> double.

    Non-negative as signed (v < 2**63): plain cvtsi2sd.  Negative as
    signed: the standard fixup (t = (v >> 1) | (v & 1), convert t,
    double it).  Both paths equal float(v) on their own domain.
    """
    _exact_int(v, "v", 1 << 512, -(1 << 512))
    v &= MASK64
    if v < (1 << 63):
        return float(v)
    t = (v >> 1) | (v & 1)
    return float(t) * 2.0


def format_f(x):
    """C printf("%f") of a double: 6 digits after the point.

    Python's "%.6f" matches C except for NaN: C prints "-nan" for the
    negative (sign-bit-set) QNaN that x86 DIVSD produces, while Python
    prints "nan" for any NaN.
    """
    _exact_float(x, "x")
    if math.isnan(x):
        return "-nan" if math.copysign(1.0, x) < 0 else "nan"
    if math.isinf(x):
        return "inf" if x > 0 else "-inf"
    return "%.6f" % x


def div_double(a, b):
    """x86 DIVSD semantics: a / b, with a / 0.0 yielding +inf / -inf for
    nonzero a and a (sign-bit-set) QNaN for 0.0 / 0.0, as the binary's
    divsd does (Python's float division raises instead)."""
    _exact_float(a, "a")
    _exact_float(b, "b")
    if b == 0.0:
        if a == 0.0 or math.isnan(a):
            return math.copysign(float("nan"), -1.0)
        return math.copysign(float("inf"), math.copysign(1.0, a))
    return a / b


def map_at(registry, i):
    """std::map::at(i): the key must exist, else out_of_range ("map::at")."""
    _exact_dict(registry, "registry")
    _exact_int(i, "i", 1 << 512, -(1 << 512))
    if i not in registry:
        raise ValueError("map::at")
    return registry[i]


def insert_or_assign(out, key, value):
    """The out-map insert-or-assign (lower_bound + map_node_create
    0x5ef3ed0 on a miss, string move-assign 0x5eebb20 into node+0x40).
    In dict terms this is plain assignment; a miss creates the entry."""
    _exact_dict(out, "out")
    _exact_str(key, "key")
    _exact_str(value, "value")
    out[key] = value


def scalar_sum(entries):
    """0x5f6c300 -> 0x5da4de0: sum of +0x10 over the non-null pointers
    in [begin, end).  entries is a list of (is_null, plus10_value)."""
    if type(entries) not in (list, tuple):
        raise ValueError("entries must be an exact list or tuple")
    total = 0
    for is_null, value in entries:
        if not is_null:
            total = (total + value) & MASK64
    return total


def level_skip(level, elem_count):
    """The filler's per-level skip (filler.txt 0x5ef2197..0x5ef21aa):
    a level is skipped (no snapshot accumulation, no metric insert, no
    outer-map node) when its first 16 bytes are both zero and it has no
    elements.  Its elem/flagged counts still join the Sum totals."""
    _exact_dict(level, "level")
    _exact_int(elem_count, "elem_count", 1 << 512, -(1 << 512))
    return level["f00"] == 0 and level["f08"] == 0 and elem_count <= 0


def ratio_for_level(level, level_index):
    """The filler's per-level ratio (filler.txt 0x5ef22e2..0x5ef2329):
    0.0 for level 0 or when (L+0x20 + L+0x10) is 0, else
    (double)(L+0x30 + L+0x28) / (double)(L+0x20 + L+0x10)."""
    if type(level) not in (dict, bytes, bytearray, memoryview):
        raise ValueError("level must be an exact level record")
    _exact_int(level_index, "level_index", 1 << 512, -(1 << 512))
    if level_index == 0:
        return 0.0
    den = (level["f20"] + level["f10"]) & MASK64
    if den == 0:
        return 0.0
    num = (level["f30"] + level["f28"]) & MASK64
    return u64_to_double(num) / u64_to_double(den)


def metric_values(level, elem_count, flagged_count, s_value, dense,
                  ratio):
    """0x5ef1630: the 21 metric values for one level struct.

    level is a dict of the LEVEL_FIELDS (i64 values, f68 an i32);
    elem_count / flagged_count are the i32 counts; s_value is the
    0x5f6c300 sum as a double; dense is the dense double; ratio is the
    filler ratio.  Returns {metric_id: float} for ids 1..21.
    """
    _exact_dict(level, "level")
    _exact_int(elem_count, "elem_count", 1 << 512, -(1 << 512))
    _exact_int(flagged_count, "flagged_count", 1 << 512, -(1 << 512))
    _exact_float(s_value, "s_value")
    _exact_float(dense, "dense")
    _exact_float(ratio, "ratio")
    f = level
    rdx_total = (f["f10"] + f["f18"] + f["f20"]) & MASK64
    r14_total = (f["f28"] + f["f30"]) & MASK64
    base = u64_to_double((f["f00"] + 1) & MASK64) / ONE_MILLION
    f68 = s32(f["f68"])
    return {
        1: float(s32(elem_count)),
        2: float(s32(flagged_count)),
        3: s_value,
        4: dense,
        5: u64_to_double(rdx_total) * K2_30,
        6: u64_to_double(f["f10"]) * K2_30,
        7: u64_to_double(f["f18"]) * K2_30,
        8: u64_to_double(f["f28"]) * K2_30,
        9: u64_to_double((f["f28"] - f["f18"]) & MASK64) * K2_30,
        10: u64_to_double(f["f38"]) * K2_30,
        11: ratio,
        12: div_double(u64_to_double(rdx_total) * K2_20, base),
        13: div_double(u64_to_double(r14_total) * K2_20, base),
        14: u64_to_double(f["f00"]) / ONE_MILLION,
        15: u64_to_double(f["f08"]) / ONE_MILLION,
        16: float(f68),
        17: 0.0 if f68 == 0 else
            div_double(u64_to_double(f["f00"]) / ONE_MILLION, float(f68)),
        18: u64_to_double(f["f50"]),
        19: u64_to_double(f["f58"]),
        20: u64_to_double(f["f20"]) * K2_30,
        21: u64_to_double(f["f30"]) * K2_30,
    }


def snapshot_add(snapshot, level):
    """Lane-wise accumulation of one level struct into the snapshot
    (filler.txt 0x5ef21b0..0x5ef229b): paddq for the i64 lanes, paddd
    for the i32 at +0x68.  Returns a new snapshot dict."""
    _exact_dict(snapshot, "snapshot")
    _exact_dict(level, "level")
    out = {}
    for field in LEVEL_FIELDS:
        if field in I32_FIELDS:
            out[field] = s32(snapshot[field] + level[field])
        else:
            out[field] = (snapshot[field] + level[field]) & MASK64
    return out


def zero_level():
    """An all-zero level struct / snapshot."""
    return {field: 0 for field in LEVEL_FIELDS}


def sum_ratio(snapshot, owner90, owner98):
    """The Sum node's ratio (filler.txt 0x5ef251a..0x5ef2565): 0.0 when
    (owner+0x90 + owner+0x98) is 0, else (double)(snap+0x30 +
    snap+0x28) / (double)(owner+0x90 + owner+0x98)."""
    if type(snapshot) not in (dict, bytes, bytearray, memoryview):
        raise ValueError("snapshot must be an exact level record")
    _exact_int(owner90, "owner90", 1 << 512, -(1 << 512))
    _exact_int(owner98, "owner98", 1 << 512, -(1 << 512))
    den = (owner90 + owner98) & MASK64
    if den == 0:
        return 0.0
    num = (snapshot["f30"] + snapshot["f28"]) & MASK64
    return u64_to_double(num) / u64_to_double(den)


def fill_outer(levels, per_level, owner90, owner98):
    """The filler 0x5ef1fa0 (normal path): builds the outer map
    {marker: {metric_id: float}}.

    levels is the list of level structs (dicts of LEVEL_FIELDS);
    per_level is the parallel list of (elem_count, flagged_count,
    s_value, dense); owner90/owner98 are the owner u64s at +0x90/+0x98.
    A level is skipped by level_skip; the Sum node (marker -1) is
    inserted unconditionally, its metrics computed from the accumulated
    snapshot with the summed elem/flagged/S totals and dense 0.0.
    """
    if type(levels) not in (list, tuple):
        raise ValueError("levels must be an exact list or tuple")
    if type(per_level) not in (list, tuple):
        raise ValueError("per_level must be an exact list or tuple")
    _exact_int(owner90, "owner90", 1 << 512, -(1 << 512))
    _exact_int(owner98, "owner98", 1 << 512, -(1 << 512))
    if len(levels) != len(per_level):
        raise ValueError("levels and per_level must be parallel")
    outer = {}
    snapshot = zero_level()
    elem_total = 0
    flagged_total = 0
    s_total = 0.0
    for index, (level, (elem, flagged, s_value, dense)) in enumerate(
            zip(levels, per_level)):
        elem_total = (elem_total + s32(elem)) & MASK32
        flagged_total = (flagged_total + s32(flagged)) & MASK32
        if level_skip(level, elem):
            continue
        snapshot = snapshot_add(snapshot, level)
        s_total += s_value
        outer[index] = metric_values(
            level, elem, flagged, s_value, dense,
            ratio_for_level(level, index))
    # The Sum node: totals, snapshot, dense 0.0 (filler.txt 0x5ef251a..).
    outer[-1] = metric_values(
        snapshot, s32(elem_total), s32(flagged_total), s_total, 0.0,
        sum_ratio(snapshot, owner90, owner98))
    return outer


def label_for(marker):
    """The main routine's level label (main.txt 0x5efa3a0..0x5efa440):
    "Sum" for marker -1, else "L" + decimal(marker)."""
    _exact_int(marker, "marker", 1 << 512, -(1 << 512))
    if marker == -1:
        return "Sum"
    return "L" + to_decimal(marker)


def compaction_key(label, metric_name):
    """The out-map key: "compaction." + label + "." + name."""
    _exact_str(label, "label")
    _exact_str(metric_name, "metric_name")
    return "compaction." + label + "." + metric_name


def emit_compaction_stats(outer, name_map=None):
    """The main routine 0x5efa010: outer map -> out map.

    outer is {marker: {metric_id: float}}; name_map is the metric-id ->
    internal-name table (defaults to the global pair map's first
    strings).  Returns the out map (dict of str -> str), values
    formatted with "%f" (6 decimal places)."""
    _exact_dict(outer, "outer")
    if name_map is not None:
        _exact_dict(name_map, "name_map")
    _exact_tables()
    names = PAIR_FIRST if name_map is None else name_map
    out = {}
    for marker in sorted(outer):
        label = label_for(marker)
        for metric_id in sorted(outer[marker]):
            name = map_at(names, metric_id)
            key = compaction_key(label, name)
            insert_or_assign(out, key,
                             format_f(outer[marker][metric_id]))
    return out


def tag_index(i, ebp):
    """0x5fc9e20: the (i, ebp) -> tag table.  Returns 0xe (skip) for
    out-of-range inputs."""
    _exact_int(i, "i", 1 << 512, -(1 << 512))
    _exact_int(ebp, "ebp", 1 << 512, -(1 << 512))
    if i == 0:
        return 0 if ebp == 0 else 1 if ebp == 1 else 0xE
    if i == 1:
        return 2 if ebp == 0 else 3 if ebp == 1 else 0xE
    if i == 2:
        return 4 if ebp == 0 else 5 if ebp == 1 else 0xE
    return 0xE


def part_a(i):
    """0x5fc9960: the first half of a summary name, for i in {0,1,2,4}."""
    _exact_int(i, "i", 1 << 512, -(1 << 512))
    names = {
        0: "memtable-limit",
        1: "l0-file-count-limit",
        2: "pending-compaction-bytes",
        4: "write-buffer-manager-limit",
    }
    if i not in names:
        raise ValueError("part_a undefined for %d" % i)
    return names[i]


def part_b(ebp):
    """0x5fc9ce0: the second half of a summary name, for ebp in {0,1}."""
    _exact_int(ebp, "ebp", 1 << 512, -(1 << 512))
    if ebp == 0:
        return "delays"
    if ebp == 1:
        return "stops"
    raise ValueError("part_b undefined for %d" % ebp)


def name_builder(i, ebp):
    """0x5fca2d0: part_a(i) + "-" + part_b(ebp), defined only when the
    gates (i <= 2 or i == 4) and (ebp in {0, 1}) pass; else ""."""
    _exact_int(i, "i", 1 << 512, -(1 << 512))
    _exact_int(ebp, "ebp", 1 << 512, -(1 << 512))
    if not (i <= 2 or i == 4):
        return ""
    if ebp not in (0, 1):
        return ""
    return part_a(i) + "-" + part_b(ebp)


def final_summary(owner):
    """The summary consumer 0x5ef5d40: owner fields -> the seven
    trailing out-map entries.

    owner is a dict keyed by offset: 0xb8, 0xd0, 0xe0 (tag-selected
    counters: owner+0xb8 + tag*8 for tags 0, 3, 5), 0xe8, 0xf0
    (ongoing-compaction counters).  Returns the
    out map (dict of str -> str), values as decimal strings."""
    _exact_dict(owner, "owner")
    _exact_tables()
    out = {}
    delays_total = 0
    stops_total = 0
    ebp = 0
    for i in range(3):
        tag = tag_index(i, ebp)
        if tag == 0xE:
            ebp = 1
            continue
        value = owner[0xB8 + tag * 8]
        insert_or_assign(out, name_builder(i, ebp), to_decimal(value))
        if ebp == 0:
            delays_total = (delays_total + value) & MASK64
        else:
            stops_total = (stops_total + value) & MASK64
        ebp = 1
    insert_or_assign(
        out, "cf-l0-file-count-limit-delays-with-ongoing-compaction",
        to_decimal(owner[0xE8]))
    insert_or_assign(
        out, "cf-l0-file-count-limit-stops-with-ongoing-compaction",
        to_decimal(owner[0xF0]))
    insert_or_assign(out, "total-stops", to_decimal(stops_total))
    insert_or_assign(out, "total-delays", to_decimal(delays_total))
    return out


def build_map(levels, per_level, owner90, owner98, owner_fields):
    """The whole behaviour end to end: filler + main emission + the
    summary consumer.  Returns the merged out map."""
    if type(levels) not in (list, tuple):
        raise ValueError("levels must be an exact list or tuple")
    if type(per_level) not in (list, tuple):
        raise ValueError("per_level must be an exact list or tuple")
    _exact_int(owner90, "owner90", 1 << 512, -(1 << 512))
    _exact_int(owner98, "owner98", 1 << 512, -(1 << 512))
    _exact_dict(owner_fields, "owner_fields")
    _exact_tables()
    outer = fill_outer(levels, per_level, owner90, owner98)
    out = emit_compaction_stats(outer)
    out.update(final_summary(owner_fields))
    return out
