#!/usr/bin/env python3
"""RE-001: node #115 stats-snapshot consumer 0x5eefda0.

Maps the Block-cache dump routine that formats a published stats snapshot
into a human-readable string: header line (name, capacity, usage, table
size, occupancy, collections, last copies, last seconds, seconds since),
the entry-stats header, one line per non-empty entry slot, and a trailing
newline.

Bound to artifact artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
(provenance/artifacts.json).  All semantics below are read off the raw
disassembly excerpts in research/work-items/RE-001-snapshot-consumer-efda0-115/
(main.txt, fmt.txt, elapsed.txt, walker.txt, initializer.txt); nothing is
inferred from the names of the literals alone.

Snapshot layout (312 bytes, published copy; see the work-item README):
  +0x00 capacity      u64, slot +0x70 chain result, human-size formatted
  +0x08 usage         u64, slot +0x78 chain result, human-size formatted
  +0x10 table_size    u64, slot +0x88 result (0 when the slot is the identity)
  +0x18 occupancy     u64, slot +0x80 result (-1 when the slot is the identity)
  +0x20 name          std::string "name@0x<ptr>#<pid>"
  +0x40..+0xb0 values 14 x u64, one per entry slot
  +0xb0..+0x120 counts 14 x u64, one per entry slot (zero skips the line)
  +0x120 sequence     u32, incremented on every fill ("collections")
  +0x124 no_progress  u32, bumped when the progress check fails ("last_copies")
  +0x128 prev_value   u64, first slot +0x98 return at fill time
  +0x130 last_value   u64, second slot +0x98 return ("last produced value")

The +0x128 reading corrects open PR #3049's records.json, which called it
the chain-head value: the filler stores its FOURTH argument (rcx, the first
slot return) at +0x128, not its third argument (rdx, the chain head).
"""

import math
import struct

ARTIFACT_SHA256 = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
CONSUMER = 0x5EEFDA0
WALKER = 0x5D4D490
WALKER_GLOBAL = 0x64ECF80
NAME_TABLE = 0x6503DC0

# Entry-slot names, in slot order, as installed by the static initializer
# 0x5f007f0 (initializer.txt): std::string objects built from the literals
# at the addresses below.  Slot i reads table[i] as {data, length}.
NAMES = [
    "DataBlock", "FilterBlock", "FilterMetaBlock", "DeprecatedFilterBlock",
    "IndexBlock", "OtherBlock", "WriteBuffer",
    "CompressionDictionaryBuildingBuffer", "FilterConstruction",
    "BlockBasedTableReader", "FileMetadata", "BlobValue", "BlobCache",
    "Misc",
]
NAME_LITERALS = [
    0x443813, 0x444690, 0x44D04B, 0x44DEDE, 0x441A5A, 0x430F60, 0x44532E,
    0x95B240, 0x43A503, 0x433FE7, 0x4393E5, 0x44A2C1, 0x43A516, 0x433FFD,
]
# Sibling table at 0x6503C00, initialized by the same function, same roles
# in lowercase-hyphen form.  Its consumer is NOT pinned here (open lead:
# the sibling consumer 0x5ef8360 is the unexamined candidate).
SIBLING_NAMES = [
    "data-block", "filter-block", "filter-meta-block",
    "deprecated-filter-block", "index-block", "other-block",
    "write-buffer", "compression-dictionary-building-buffer",
    "filter-construction", "block-based-table-reader", "file-metadata",
    "blob-value", "blob-cache", "misc",
]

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
    _exact_str(ARTIFACT_SHA256, "artifact sha256")
    _exact_int(CONSUMER, "consumer", 1 << 512, -(1 << 512))
    _exact_int(MASK64, "mask64", 1 << 512, -(1 << 512))
    _exact_list(NAMES, "names")
    _exact_pinned(NAMES, "names")
    _exact_list(NAME_LITERALS, "name literals")
    _exact_pinned(NAME_LITERALS, "name literals")
    _exact_int(NAME_TABLE, "name table", 1 << 512, -(1 << 512))
    _exact_list(SIBLING_NAMES, "sibling names")
    _exact_pinned(SIBLING_NAMES, "sibling names")
    _exact_int(WALKER, "walker", 1 << 512, -(1 << 512))
    _exact_int(WALKER_GLOBAL, "walker global", 1 << 512, -(1 << 512))
    _exact_int(_DIV_MAGIC, " div magic", 1 << 512, -(1 << 512))
    _exact_float(_NEG_QNAN, " neg qnan")

def _qword(name, value):
    _exact_str(name, "name")
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError("%s is not a qword: %r" % (name, value))
    return value & MASK64


def _dword(name, value):
    _exact_str(name, "name")
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError("%s is not a dword: %r" % (name, value))
    return value & 0xFFFFFFFF
_DIV_MAGIC = 0x431BDE82D7B634DB  # (x * magic >> 64) >> 18 == x // 1_000_000
_NEG_QNAN = struct.unpack("<d", struct.pack("<Q", 0xFFF8000000000000))[0]


def u64_to_f64(value):
    """Unsigned 64-bit to double, exactly as the binary's fixup does it.

    cvtsi2sd converts signed, so for a value with the sign bit set the
    code takes the fixup path: t = (v >> 1) | (v & 1), convert t, double
    it.  The fixup is the standard correctly-rounded unsigned conversion:
    spot-checked against float(v) on 200,000 random 64-bit values with no
    difference, so the branch is reproduced literally rather than
    short-circuited to float(v).
    """
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    value = _qword("value", value)
    if value < (1 << 63):
        return float(value)
    t = (value >> 1) | (value & 1)
    d = float(t)
    return d + d


def format_human_size(value):
    """The 0x61d0ba0 formatter: "%.2f KB|MB|GB|TB" (fmt.txt).

    x starts at the value as a double, is scaled by 1/1024 until it is
    below 1024.0 or the TB suffix is reached, then snprintf "%.2f %s".
    """
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    x = u64_to_f64(value)
    for suffix in ("KB", "MB", "GB"):
        x *= 1.0 / 1024.0
        if x < 1024.0:
            return "%.2f %s" % (x, suffix)
    x *= 1.0 / 1024.0
    return "%.2f TB" % x


def elapsed_ns(last_value, prev_value):
    """The 0x5eee580 helper (elapsed.txt): last - prev when prev < last,
    else last.  Unsigned 64-bit arithmetic."""
    _exact_int(last_value, "last_value", 1 << 512, -(1 << 512))
    _exact_int(prev_value, "prev_value", 1 << 512, -(1 << 512))
    last_value = _qword("last_value", last_value)
    prev_value = _qword("prev_value", prev_value)
    if prev_value < last_value:
        return (last_value - prev_value) & MASK64
    return last_value


def divide_by_1e6(value):
    """The magic multiply at 0x5eeffab: (x * 0x431bde82d7b634db >> 64) >> 18.

    Verified against x // 1_000_000 on 200,010 values (0, 1, 10**6 - 1,
    10**6, 2**63, 2**64 - 1 and 200,000 random 64-bit values): no mismatch.
    """
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    value = _qword("value", value)
    return (((value * _DIV_MAGIC) >> 64) & MASK64) >> 18


def format_g6(value):
    """iostream default double formatting: %g with precision 6.

    Python's %.6g drops the sign of a NaN; the binary's stream prints
    "-nan" for a negative NaN (the x86 DIVSD 0.0/0.0 indefinite QNaN),
    so the sign is restored explicitly.
    """
    _exact_float(value, "value")
    if math.isnan(value):
        return "-nan" if math.copysign(1.0, value) < 0 else "nan"
    return "%.6g" % value


def fdiv(a, b):
    """IEEE divsd: Python float division, except a zero divisor yields
    the x86 result instead of raising: +inf / -inf, or the indefinite
    QNaN (which the stream prints as "-nan") for 0.0 / 0.0."""
    _exact_float(a, "a")
    _exact_float(b, "b")
    if b == 0.0:
        if a == 0.0:
            return _NEG_QNAN
        return math.inf if a > 0 else -math.inf
    return a / b


def walk_chain(links):
    """The 3-link handler walk at 0x5eeff66 (main.txt).

    links is a list of {"slot": int, "value": int} in chain order.  The
    first link whose vtable slot +0x98 differs from the walker 0x5d4d490
    has its slot called with the link and its return is the result; when
    the first two links both carry the walker, the third link's slot is
    called unconditionally.  A chain shorter than the walk needs raises.
    """
    if type(links) not in (list, tuple):
        raise ValueError("links must be an exact list or tuple")
    if not links:
        raise ValueError("walk_chain needs at least one link")
    # Slot addresses are qwords, compared at width; links past the
    # chosen one (and unchosen values) stay unread.
    if _qword("slot", links[0]["slot"]) != WALKER:
        return _qword("value", links[0]["value"])
    if len(links) < 2:
        raise ValueError("walk ran past the end of the chain at link 2")
    if _qword("slot", links[1]["slot"]) != WALKER:
        return _qword("value", links[1]["value"])
    if len(links) < 3:
        raise ValueError("walk ran past the end of the chain at link 3")
    return _qword("value", links[2]["value"])


def render_snapshot(snapshot, chain):
    """Format one published snapshot exactly as 0x5eefda0 does.

    snapshot fields: name (str), capacity, usage, table_size, occupancy,
    sequence, no_progress, prev_value, last_value (ints), counts and
    values (lists of 14 ints each).  chain is the walk input for
    walk_chain.  Returns the full text, including the trailing newline.
    """
    _exact_dict(snapshot, "snapshot")
    if type(chain) not in (list, tuple):
        raise ValueError("chain must be an exact list or tuple")
    _exact_tables()
    counts = snapshot["counts"]
    values = snapshot["values"]
    if len(counts) != 14 or len(values) != 14:
        raise ValueError("counts and values must each hold 14 slots")
    out = []
    out.append("Block cache ")
    out.append(snapshot["name"])
    out.append(" capacity: " + format_human_size(snapshot["capacity"]))
    out.append(" usage: " + format_human_size(snapshot["usage"]))
    out.append(" table_size: " + str(_qword("table_size", snapshot["table_size"])))
    out.append(" occupancy: " + str(_qword("occupancy", snapshot["occupancy"])))
    out.append(" collections: " + str(_dword("sequence", snapshot["sequence"])))
    out.append(" last_copies: " + str(_dword("no_progress", snapshot["no_progress"])))
    last_secs = fdiv(
        u64_to_f64(elapsed_ns(snapshot["last_value"], snapshot["prev_value"])),
        1000000.0,
    )
    out.append(" last_secs: " + format_g6(last_secs))
    slot_now = walk_chain(chain)
    secs_since = divide_by_1e6(
        (slot_now - _qword("last_value", snapshot["last_value"])) & MASK64)
    out.append(" secs_since: " + str(secs_since))
    out.append("\n")
    out.append("Block cache entry stats(count,size,portion):")
    capacity = u64_to_f64(snapshot["capacity"])
    for i in range(14):
        # Count is a qword: a wide spelling of zero skips the line
        # (and leaves that slot's value unread).
        if _qword("count", counts[i]) == 0:
            continue
        portion = fdiv(u64_to_f64(values[i]) * 100.0, capacity)
        out.append(
            " " + NAMES[i]
            + "(" + str(_qword("count", counts[i]))
            + "," + format_human_size(values[i])
            + "," + format_g6(portion) + "%)"
        )
    out.append("\n")
    return "".join(out)
