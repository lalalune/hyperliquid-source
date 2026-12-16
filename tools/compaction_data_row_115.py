"""Python model of node #115's compaction-stats per-level data-row formatter.

The formatter is the routine at 0x5eed6f0 (FDE 0x5eed6f0..0x5eedd9e).  It
writes one data row into the caller's character buffer (the big dump
caller's stack buffer at rsp+0x4c0, 2024 bytes) with a single
__snprintf_chk call on a 2000-byte budget:

    %4s %6d/%-3d %8s %5.1f %8.1f %7.1f %8.1f %9.1f %8.1f %9.1f %5.1f %8.1f %8.1f
    %9.2f %17.2f %9d %8.3f %7s %6s %9.1f %9.1f\\n

The 22 fields are the caller-supplied label followed by the 21 metric
values of one per-level (or Sum / Int / priority) map<int, double>,
keys 1..21 in order.  The metric names are the global pair map's FIRST
strings (see research/work-items/RE-001-compaction-stats-header-115/
records.json, pair_table; keys 1..21).  The row's 22 fields sit under
the header's 21 columns: the %6d/%-3d pair (NumFiles/CompactedFiles)
shares the header's single "Files" column, and the other 19 metric
fields sit under the header columns for keys 3..21.  The header row is
192 characters long including the newline; a data row is 192
characters when the human-size string fits in its %8s field, and
longer when it does not (e.g. "117.74 MB" is 9 characters).

How each metric is read and rendered (verified against main.txt):

* keys 21, 20, 19, 18, 16, 14, 13, 10, 9, 7, 6, 5, 4, 3 come from the
  map accessor 0x5eebac0 (std::map<int, double>::at: lower_bound(key) +
  equality check, throws __throw_out_of_range("map::at") on a miss);
  keys 17, 15, 12, 11, 8, 2, 1 come from seven inlined lower_bound +
  equality lookups that throw at the same message (0x4408a7).
* keys 1, 2, 16 are truncated to 32-bit int with cvttsd2si and printed
  %6d, %-3d, %9d.  A missing key throws; a NaN / infinite /
  out-of-range double truncates to INT32_MIN, exactly as cvttsd2si to
  a 32-bit register does.
* key 3 (SizeBytes) is converted to an unsigned long the same way the
  binary does (plain cvttsd2si below 2**63, subtract-2**63 + flip-bit-63
  at or above it) and printed by the human-size formatter 0x61d0ba0:
  "%.2f KB|MB|GB|TB", scaling by 1/1024 until below 1024.0.  A negative
  long is treated as its unsigned bit pattern, as the formatter does.
* keys 18, 19 (KeyIn, KeyDrop) are truncated to long and printed by the
  integer formatter 0x61d0940: "%li" (|n| <= 9999), "%liK" (n/1000,
  |n| <= 9999999), "%liM" (n/1e6, |n| <= 9999999999), "%liG" (n/1e9),
  with truncating signed division.
* the other keys print as doubles: %5.1f (4), %8.1f (5), %7.1f (6),
  %8.1f (7), %9.1f (8), %8.1f (9), %9.1f (10), %5.1f (11), %8.1f (12),
  %8.1f (13), %9.2f (14), %17.2f (15), %8.3f (17), %9.1f (20),
  %9.1f (21).  The 15 doubles reach the snprintf as xmm0..xmm7 (keys
  4..11) plus seven stack varargs (keys 12, 13, 14, 15, 17, 20, 21);
  the full vararg order is re-derived from main.txt by verify.py.

The formatter is called exactly four times, all inside the big dump
caller 0x5ef66e0..0x5ef8049 (see callers.tsv): once per level with the
label "L" + decimal(level) (0x5ef6b84), once for the Sum row with the
label "Sum" (0x5ef6e09), once for the aggregate row with the label
"Int" (0x5ef70de), and once per priority with the label from the
priority-name table (0: Bottom, 1: Low, 2: High, 3: User, else Invalid)
via 0x5fcebc0 (0x5ef72dd).  The caller appends the buffer to its output
string after each call.
"""

import math
import re
import struct

# First strings of the global pair map at 0x6503a00, keys 1..21: the
# metric names.  Derived from the static initializer 0x5efbd80; see
# research/work-items/RE-001-compaction-stats-header-115/records.json
# (pair_table) and derive_names.py there.
FIRST = {
    1: "NumFiles",
    2: "CompactedFiles",
    3: "SizeBytes",
    4: "Score",
    5: "ReadGB",
    6: "RnGB",
    7: "Rnp1GB",
    8: "WriteGB",
    9: "WnewGB",
    10: "MovedGB",
    11: "WriteAmp",
    12: "ReadMBps",
    13: "WriteMBps",
    14: "CompSec",
    15: "CompMergeCPU",
    16: "CompCount",
    17: "AvgSec",
    18: "KeyIn",
    19: "KeyDrop",
    20: "RblobGB",
    21: "WblobGB",
}

# Second strings (the header-row display names) for the same keys.
SECOND = {
    1: "Files",
    2: "CompactedFiles",
    3: "Size",
    4: "Score",
    5: "Read(GB)",
    6: "Rn(GB)",
    7: "Rnp1(GB)",
    8: "Write(GB)",
    9: "Wnew(GB)",
    10: "Moved(GB)",
    11: "W-Amp",
    12: "Rd(MB/s)",
    13: "Wr(MB/s)",
    14: "Comp(sec)",
    15: "CompMergeCPU(sec)",
    16: "Comp(cnt)",
    17: "Avg(sec)",
    18: "KeyIn",
    19: "KeyDrop",
    20: "Rblob(GB)",
    21: "Wblob(GB)",
}

# Row column keys after the label, in the order the formatter passes
# them to the row snprintf (derived from main.txt: the 14 map::at
# calls plus the 7 inlined lookups, then the register/stack varargs
# in format order; see verify.py check 10).
COLUMN_KEYS = list(range(1, 22))

# The row format literal at 0x96c040.
ROW_FORMAT = ("%4s %6d/%-3d %8s %5.1f %8.1f %7.1f %8.1f %9.1f %8.1f %9.1f "
              "%5.1f %8.1f %8.1f %9.2f %17.2f %9d %8.3f %7s %6s %9.1f "
              "%9.1f\n")

# (key, printf width, precision) for the 15 double columns, in format
# order.
DOUBLE_COLUMNS = [
    (4, 5, 1), (5, 8, 1), (6, 7, 1), (7, 8, 1), (8, 9, 1), (9, 8, 1),
    (10, 9, 1), (11, 5, 1), (12, 8, 1), (13, 8, 1), (14, 9, 2),
    (15, 17, 2), (17, 8, 3), (20, 9, 1), (21, 9, 1),
]

MAXLEN = 2000
INT64_MIN = -(1 << 63)
INT64_MAX = (1 << 63) - 1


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
    _exact_list(COLUMN_KEYS, "column keys")
    _exact_pinned(COLUMN_KEYS, "column keys")
    _exact_list(DOUBLE_COLUMNS, "double columns")
    _exact_pinned(DOUBLE_COLUMNS, "double columns")
    _exact_dict(FIRST, "first")
    _exact_pinned(FIRST, "first")
    _exact_int(INT64_MAX, "int64 max", 1 << 512, -(1 << 512))
    _exact_int(INT64_MIN, "int64 min", 1 << 512, -(1 << 512))
    _exact_int(MAXLEN, "maxlen", 1 << 512, -(1 << 512))
    _exact_str(ROW_FORMAT, "row format")
    _exact_dict(SECOND, "second")
    _exact_pinned(SECOND, "second")

def _c_string(text):
    """The part of `text` a C ``%s`` conversion reads: up to the NUL.

    The formatter passes the label as a char* to __snprintf_chk, so a
    label containing an embedded NUL ends there; the bytes after it are
    not part of the string the binary formats, and must not lengthen
    the row either. (The header formatter model already reads its
    name/label/display strings this way.)
    """
    _exact_str(text, "text")
    if type(text) is not str:
        raise ValueError("label must be a string")
    return text.split("\x00", 1)[0]


def _double(value, name="value"):
    if type(value) not in (int, float):
        raise ValueError("value must be an exact number")
    _exact_str(name, "name")
    # A native double field: bool never aliases 1.0.
    if type(value) not in (int, float):
        raise ValueError("%s must be a number" % name)
    try:
        return float(value)
    except OverflowError:
        raise ValueError("%s is out of double range" % name)


def _exact(value, name, mask=(1 << 64) - 1):
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    _exact_str(name, "name")
    _exact_int(mask, "mask", 1 << 512, -(1 << 512))
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value & mask


def cvttsd2si(value):
    """Truncate a double to a signed 64-bit long, as cvttsd2si does.

    NaN, infinities and out-of-range values yield INT64_MIN (the
    instruction's indefinite value).
    """
    if type(value) not in (int, float):
        raise ValueError("value must be an exact number")
    value = _double(value)
    if math.isnan(value) or math.isinf(value):
        return INT64_MIN
    if value >= 2.0 ** 63 or value < -2.0 ** 63:
        return INT64_MIN
    return int(value)


def cvttsd2si32(value):
    """Truncate a double to a signed 32-bit int, as cvttsd2si to a
    32-bit register does (the form the formatter uses for keys 1, 2
    and 16).  NaN, infinities and out-of-range values yield INT32_MIN.
    """
    if type(value) not in (int, float):
        raise ValueError("value must be an exact number")
    value = _double(value)
    if math.isnan(value) or math.isinf(value):
        return -(1 << 31)
    if value >= 2.0 ** 31 or value < -2.0 ** 31:
        return -(1 << 31)
    return int(value)


def trunc_div(n, d):
    """Truncating signed division, as the magic-multiply sequences do."""
    _exact_int(n, "n", 1 << 512, -(1 << 512))
    _exact_int(d, "d", 1 << 512, -(1 << 512))
    if type(n) is not int or type(d) is not int:
        raise ValueError("division operands must be exact integers")
    if d == 0:
        raise ValueError("division by zero")
    q = abs(n) // abs(d)
    return -q if (n < 0) != (d < 0) else q


def int_format(n):
    """The integer formatter 0x61d0940: "%li" / "%liK" / "%liM" / "%liG".

    The thresholds compare |n|; the INT64_MIN quirk is reproduced: its
    absolute value stays INT64_MIN (negative), which is <= 9999 signed,
    so it takes the plain "%li" path.
    """
    _exact_int(n, "n", 1 << 512, -(1 << 512))
    # The formatter argument is a signed 64-bit long.
    n = _exact(n, "integer value")
    if n >= (1 << 63):
        n -= 1 << 64
    a = n if n >= 0 else (-n if n != INT64_MIN else INT64_MIN)
    if a <= 9999:
        return "%d" % n
    if a <= 9999999:
        return "%dK" % trunc_div(n, 1000)
    if a <= 9999999999:
        return "%dM" % trunc_div(n, 1000000)
    return "%dG" % trunc_div(n, 1000000000)


def u64_of_double(value):
    """The unsigned long the formatter passes to the human-size formatter
    for key 3 (SizeBytes).

    Below 2**63 the binary uses plain cvttsd2si; at or above 2**63 it
    subtracts 2**63, converts, and flips bit 63, which is exactly
    trunc(value) mod 2**64 for value in [0, 2**64).  A negative long
    reaches the human-size formatter as its unsigned bit pattern, and
    the formatter's own negative path converts it back the same way,
    so the result is trunc(value) mod 2**64 in every case except NaN
    (INT64_MIN -> 2**63) and value >= 2**64 (the subtract path yields
    0 after the bit flip).
    """
    if type(value) not in (int, float):
        raise ValueError("value must be an exact number")
    value = _double(value)
    if math.isnan(value):
        return 1 << 63
    if value >= 2.0 ** 63:
        if value >= 2.0 ** 64:
            return 0
        return cvttsd2si(value - 2.0 ** 63) + (1 << 63)
    return cvttsd2si(value) % (1 << 64)


def human_size(u):
    """The human-size formatter 0x61d0ba0: "%.2f KB|MB|GB|TB".

    u is an unsigned 64-bit byte count.  The value is (double)u, then
    multiplied by 1/1024 until below 1024.0; the TB arm has no further
    check, so an enormous value still prints with TB.
    """
    _exact_int(u, "u", 1 << 512, -(1 << 512))
    value = float(_exact(u, "byte count"))
    for unit in ("KB", "MB", "GB"):
        value *= 1.0 / 1024.0
        if value < 1024.0:
            return "%.2f %s" % (value, unit)
    value *= 1.0 / 1024.0
    return "%.2f TB" % value


def format_double(value, width, prec):
    """One %<width>.<prec>f conversion, as C printf renders it.

    Python's % formatting rounds the exact binary value the same way
    C does; only NaN needs care: C prints "-nan" when the sign bit is
    set and "nan" otherwise, while Python prints "nan" for both.
    """
    if type(value) not in (int, float):
        raise ValueError("value must be an exact number")
    _exact_int(width, "width", 1 << 512, -(1 << 512))
    _exact_int(prec, "prec", 1 << 512, -(1 << 512))
    value = _double(value)
    # printf width/precision are signed ints: sign-extend the
    # dword, so -1 width left-justifies and negative precision is
    # treated as omitted (6 for %f), instead of requesting a
    # ~4-billion-wide field. Absurd magnitudes refuse outright.
    width = _exact(width, "width", 0xFFFFFFFF)
    prec = _exact(prec, "precision", 0xFFFFFFFF)
    if width >= (1 << 31):
        width -= 1 << 32
    if prec >= (1 << 31):
        prec -= 1 << 32
    if prec < 0:
        prec = 6
    if abs(width) > MAXLEN or prec > MAXLEN:
        raise ValueError("width/precision out of range")
    if math.isnan(value):
        negative = struct.pack("<d", value)[7] & 0x80
        body = "-nan" if negative else "nan"
        return "%*s" % (width, body)
    return "%*.*f" % (width, prec, value)


def format_row_bytes(label, metrics):
    """Format one data row for the given label and metric map.

    metrics maps keys 1..21 to doubles (the map<int, double> the
    formatter reads).  A missing key raises KeyError, matching the
    binary's __throw_out_of_range("map::at"). The formatter measures
    both field widths and the 1999-byte payload limit in bytes.
    """
    _exact_str(label, "label")
    _exact_dict(metrics, "metrics")
    _exact_tables()
    def at(key):
        # map<int, double> keys are exact ints: a bool/float key
        # in the dict never aliases the int key being read.
        for stored, value in metrics.items():
            if type(stored) is int and stored == key:
                return _double(value, "metric %d" % key)
        raise KeyError("map::at: missing metric key %d" % key)

    # Values in format order: label, ints 1-2, size string 3,
    # doubles 4..15, int 16, double 17, int strings 18-19, doubles 20-21.
    values = [_c_string(label),
              cvttsd2si32(at(1)), cvttsd2si32(at(2)),
              human_size(u64_of_double(at(3)))]
    for key, _w, _p in DOUBLE_COLUMNS[:12]:
        values.append(at(key))
    values.append(cvttsd2si32(at(16)))
    values.append(at(17))
    values.append(int_format(cvttsd2si(at(18))))
    values.append(int_format(cvttsd2si(at(19))))
    for key, _w, _p in DOUBLE_COLUMNS[13:]:
        values.append(at(key))
    # Render conversion by conversion from ROW_FORMAT.
    parts = re.findall(r"%([-0-9.]+[sdif])|([^%]+)", ROW_FORMAT)
    out = []
    vi = 0
    for conv, lit in parts:
        if lit:
            out.append(lit.encode("ascii"))
            continue
        spec = "%" + conv
        value = values[vi]
        vi += 1
        if conv.endswith("f"):
            width, prec = conv[:-1].split(".")
            out.append(format_double(value, int(width), int(prec)).encode("ascii"))
        elif conv.endswith("s"):
            out.append(spec.encode("ascii") % value.encode("utf-8"))
        else:
            out.append(spec.encode("ascii") % value)
    assert vi == len(values), (vi, len(values))
    return b"".join(out)[:MAXLEN - 1]


def format_row(label, metrics):
    """Text view. Use surrogateescape to preserve a split final UTF-8 sequence."""
    _exact_str(label, "label")
    _exact_dict(metrics, "metrics")
    _exact_tables()
    return format_row_bytes(label, metrics).decode("utf-8", "surrogateescape")
