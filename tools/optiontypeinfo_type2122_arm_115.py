"""Model of the OptionTypeInfo type-21/22 arm on node #115.

Ground: research/work-items/RE-001-optiontypeinfo-type2122-arm-115/records.json
(apply 0x60bedc0, arm 0x60bf1e0, setter 0x6099e70, map parser 0x60c1190,
create-by-name 0x609b8a0, apply-created 0x609b700, custom parse 0x60809e0,
serializer 0x60bb9a0), bound to artifact sha256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

Outcomes are ("ok", detail) / ("error", code, message) / ("delegate", address).
"delegate" records a call boundary whose return value was not supplied.
Callee Status tuples are explicit inputs and propagate unchanged. The map
parser covers printable ASCII without whitespace and at most one outer brace
pair. Other parser inputs raise ValueError for the model boundary.

Status codes: 1 kNotFound, 3 kNotSupported, 4 kInvalidArgument.
"""
from __future__ import annotations

# (map, name, type, verification, offset, flags) — the 15 type-22 entries;
# type 21 has NO entries in either map. Source: #4237 / #4263 maps packets.
TYPE22_ENTRIES = [
    ("DBOptions", "statistics", 22, 0, 0x48, 0x3401),
    ("DBOptions", "wal_filter", 22, 1, 0x188, 0x1201),
    ("DBOptions", "file_checksum_gen_factory", 22, 3, 0x1A8, 0x1400),
    ("MutableCFOptions", "prefix_extractor", 22, 2, 0x40, 0x1100),
    ("ImmutableCFOptions", "comparator", 22, 1, 0x8, 0x202),
    ("ImmutableCFOptions", "merge_operator", 22, 3, 0x20, 0x1402),
    ("ImmutableCFOptions", "compaction_filter", 22, 1, 0x30, 0x1200),
    ("ImmutableCFOptions", "compaction_filter_factory", 22, 1, 0x38, 0x1400),
    ("ImmutableCFOptions", "memtable", 22, 5, 0x68, 0x400),
    ("ImmutableCFOptions", "memtable_factory", 22, 1, 0x68, 0x400),
    ("ImmutableCFOptions", "block_based_table_factory", 22, 5, 0x78, 0x402),
    ("ImmutableCFOptions", "plain_table_factory", 22, 5, 0x78, 0x402),
    ("ImmutableCFOptions", "table_factory", 22, 1, 0x78, 0xC402),
    ("ImmutableCFOptions", "memtable_insert_with_hint_prefix_extractor", 22, 2, 0xC0, 0x0),
    ("ImmutableCFOptions", "sst_partitioner_factory", 22, 1, 0xF8, 0x1400),
]

# Entries whose record carries a non-empty parse function: the arm never sees
# them; the custom parse runs instead. The other 10 reach the arm.
CUSTOM_PARSE_ENTRIES = {
    "statistics", "wal_filter", "file_checksum_gen_factory",
    "prefix_extractor", "memtable_insert_with_hint_prefix_extractor",
}
REACHABLE_ENTRIES = {e[1] for e in TYPE22_ENTRIES} - CUSTOM_PARSE_ENTRIES

FLAG_BITS = 0x200 | 0x400 | 0x800  # the arm's flags gate
BSS_NULL_NAME = "<bss:0x6508980>"  # runtime string; contents are an open unknown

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



def _exact_tables():
    _exact_str(BSS_NULL_NAME, "bss null name")
    _exact_set(CUSTOM_PARSE_ENTRIES, "custom parse entries")
    _exact_pinned(CUSTOM_PARSE_ENTRIES, "custom parse entries")
    _exact_int(FLAG_BITS, "flag bits", 1 << 64, -(1 << 63))
    _exact_dict(MAP_ERRORS, "map errors")
    _exact_pinned(MAP_ERRORS, "map errors")
    _exact_dict(PARSE_PAIRS, "parse pairs")
    _exact_pinned(PARSE_PAIRS, "parse pairs")
    _exact_set(REACHABLE_ENTRIES, "reachable entries")
    _exact_pinned(REACHABLE_ENTRIES, "reachable entries")
    _exact_list(TYPE22_ENTRIES, "type22 entries")
    _exact_pinned(TYPE22_ENTRIES, "type22 entries")

def _exact(value, name, mask=(1 << 64) - 1):
    _exact_str(name, "name")
    _exact_int(mask, "mask", 1 << 128, -(1 << 128))
    # A native field read exactly: bool/float spellings never
    # alias, wide values wrap to the field width.
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value & mask


def _byte(value, name):
    _exact_str(name, "name")
    return _exact(value, name, 0xFF)


def _dword(value, name):
    _exact_str(name, "name")
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value & 0xFFFFFFFF


def _text(value, name):
    _exact_str(name, "name")
    if type(value) is not str:
        raise ValueError("%s must be exact text" % name)
    return value


def _present(value):
    _exact_tables()
    # Object presence is a pointer test; bool is its spelling.
    if type(value) is bool:
        return value
    return _exact(value, "object pointer") != 0


# (manager, invoker) of the custom parse pair installed for entries that
# never reach the arm. Source: records.json construction section.
PARSE_PAIRS = {
    "statistics": (0x606FA80, 0x60780A0),
    "wal_filter": (0x609F250, 0x609FC80),
    "file_checksum_gen_factory": (0x609F370, 0x60A2360),
    "prefix_extractor": (0x607D190, 0x60809E0),
    "memtable_insert_with_hint_prefix_extractor": (0x607D190, 0x60809E0),
}

MAP_ERRORS = {
    "mismatched": (4, "Mismatched key value pair, '=' expected"),
    "unexpected": (4, "Unexpected char in key"),
    "empty_key": (4, "Empty key found"),
}


def entry_by_name(name):
    _exact_str(name, "name")
    _exact_tables()
    _text(name, "name")
    for e in TYPE22_ENTRIES:
        if e[1] == name:
            return {"map": e[0], "name": e[1], "type": e[2],
                    "verification": e[3], "offset": e[4], "flags": e[5]}
    return None


def reaches_arm(name):
    """True iff the entry's parse function is empty, so apply dispatches it
    to the type-21/22 arm at 0x60bf1e0."""
    _exact_str(name, "name")
    _exact_tables()
    return _text(name, "name") in REACHABLE_ENTRIES


def effective_flags(name):
    """Stored flags with the type-22 helper's forced 0x400 applied: the
    helper ORs 0x400 into the flags of prefix_extractor and
    memtable_insert_with_hint_prefix_extractor (or $0x4,%ch at 0x6083a99)."""
    _exact_str(name, "name")
    _exact_tables()
    e = entry_by_name(name)
    if e is None:
        raise KeyError(name)
    flags = e["flags"]
    if name in ("prefix_extractor", "memtable_insert_with_hint_prefix_extractor"):
        flags |= 0x400
    return flags


def parse_map(value):
    """Model of the map parser 0x60c1190.

    The supported domain is printable ASCII without whitespace, with at most
    one outer brace pair around a flat map. Whitespace trimming and nested
    delimiter handling in 0x61d11f0 / 0x60b97f0 require separate evidence.
    ValueError identifies inputs outside this model's domain.
    Returns (True, {k: v}) or (False, (code, message)).
    A trailing ';' ends the scan cleanly at 0x60c1321.
    """
    _exact_str(value, "value")
    _exact_tables()
    _text(value, "map value")
    if any(ord(char) < 33 or ord(char) > 126 for char in value):
        raise ValueError("map model requires printable ASCII without whitespace")
    if len(value) > 2 and value.startswith("{") and value.endswith("}"):
        value = value[1:-1]
    if "{" in value or "}" in value:
        raise ValueError("map model supports a single outer brace pair and flat values")
    result = {}
    pos = 0
    while pos < len(value):
        # find_first_of("={};") from pos
        cut = len(value)
        hit = None
        for i in range(pos, len(value)):
            if value[i] in "={};":
                cut, hit = i, value[i]
                break
        if hit is None:
            return False, MAP_ERRORS["mismatched"]
        if hit != "=":
            return False, MAP_ERRORS["unexpected"]
        key = value[pos:cut]
        if key == "":
            return False, MAP_ERRORS["empty_key"]
        # value runs to the next ';' or the end
        end = value.find(";", cut + 1)
        if end == -1:
            end = len(value)
        result[key] = value[cut + 1:end]
        pos = end + 1
    return True, result


def custom_parse(name, value):
    """Model of the custom parse 0x60809e0 (helper entries only)."""
    _exact_str(name, "name")
    _exact_str(value, "value")
    _exact_tables()
    _text(name, "name")
    _text(value, "value")
    if name == "id" and value == "":
        return ("ok", "shared_ptr reset to null")
    return ("delegate", "0x61ca3d0")


def equals_path(value, config_byte3=0, slot40_is_empty_stub=True, *,
                configure_status=None, slot40_status=None, prepare_status=None):
    """Project setter 0x6099e70 with explicit callee Status inputs.

    Missing callee results yield a delegate event. A failed slot 0x40 result
    stops before PrepareOptions. A successful result continues through the
    ConfigOptions+0x3 gate, including when slot 0x40 is a real function.
    """
    _exact_str(value, "value")
    _exact_bool(slot40_is_empty_stub, "slot40_is_empty_stub")
    if configure_status is not None:
        _exact_tuple(configure_status, "configure_status")
        _exact_value(configure_status, "configure_status")
    if slot40_status is not None:
        _exact_tuple(slot40_status, "slot40_status")
        _exact_value(slot40_status, "slot40_status")
    if prepare_status is not None:
        _exact_tuple(prepare_status, "prepare_status")
        _exact_value(prepare_status, "prepare_status")
    _exact_tables()
    _text(value, "value")
    if ";" in value or "=" in value:
        ok, parsed = parse_map(value)
        if not ok:
            return ("error",) + parsed
        if configure_status is None:
            return ("delegate", {"target": "0x6097110", "slot": "0x48",
                                 "configure_options_map": parsed})
        return configure_status
    status = ("ok", "empty Status")
    # The empty-value branch at 0x6099eae skips slot 0x40.
    if value and not slot40_is_empty_stub:
        if slot40_status is None:
            return ("delegate", "slot 0x40")
        if slot40_status[0] != "ok":
            return slot40_status
        status = slot40_status
    if _byte(config_byte3, "config byte +0x3") != 0:
        if prepare_status is None:
            return ("delegate", "slot 0x28")
        return prepare_status
    return status


def no_equals_path(name, registry, entry_type=22, *, parse_status=None):
    """Project a successful nested lookup for record types 19, 21 and 22.

    registry supplies the lookup outcome. GetOptionName's return is ignored.
    Other record types also depend on a separate name-comparison boundary.
    """
    _exact_str(name, "name")
    _exact_dict(registry, "registry")
    _exact_int(entry_type, "entry_type", 1 << 128, -(1 << 128))
    if parse_status is not None:
        _exact_tuple(parse_status, "parse_status")
        _exact_value(parse_status, "parse_status")
    _exact_tables()
    _text(name, "name")
    entry_type = _dword(entry_type, "entry type")
    found = registry.get(name)
    if found is None:
        return ("error", 1, "Could not find option: " + name)
    if entry_type == 22:
        return ("delegate", "0x609a740")
    if entry_type not in (19, 21):
        raise ValueError("lookup model supports record types 19, 21 and 22")
    if parse_status is None:
        return ("delegate", "slot 0x50")
    return parse_status


def apply_arm(name, value, object_present, config_byte3=0,
              slot40_is_empty_stub=True, registry=None, *, configure_status=None):
    """Model of the type-21/22 arm at 0x60bf1e0 for one entry.

    registry supplies the nested lookup. The arm clears byte +0x3 in its
    ConfigOptions copy at 0x60bf23e before calling the setter.
    """
    _exact_str(name, "name")
    _exact_str(value, "value")
    _exact_bool(slot40_is_empty_stub, "slot40_is_empty_stub")
    if registry is not None:
        _exact_dict(registry, "registry")
    if configure_status is not None:
        _exact_tuple(configure_status, "configure_status")
        _exact_value(configure_status, "configure_status")
    _exact_tables()
    _text(value, "value")
    object_present = _present(object_present)
    entry = entry_by_name(name)
    if entry is None:
        return ("error", 1, "Could not find option: " + name)
    if entry["verification"] == 4:
        # Verification 4 returns Status OK before the type dispatch (#4311).
        return ("ok", "verification 4: never parsed")
    if not reaches_arm(name):
        manager, invoker = PARSE_PAIRS[name]
        return ("delegate", "custom parse 0x%x/0x%x" % (manager, invoker))
    flags = effective_flags(name)
    if flags & FLAG_BITS:
        if value == "":
            return ("ok", "empty value")
        if not object_present:
            return ("error", 1, "Could not find configurable: " + name)
    else:
        if value == "":
            return ("ok", "empty value")
    # Main body 0x60bf212: ConfigOptions copy, then split on '='.
    if "=" in value:
        return equals_path(value, 0, slot40_is_empty_stub,
                           configure_status=configure_status)
    return no_equals_path(name, registry or {}, entry["type"])


def serialize_type22(name, object_present, config_byte4=0, config_u32_28=0,
                     object_name="BasicStatistics", object_options=None):
    """Model of the serializer's type-22 arm (entry 0x60bbbf0).

    config_byte4 / config_u32_28 are ConfigOptions+0x4 / +0x28 (C++ names open).
    object_options supplies the complete string returned by 0x60971c0.
    When omitted, that call yields a delegate event. The helper receives a
    semicolon ConfigOptions delimiter; its internals remain a call boundary.
    Returns ("ok", emitted_string).
    """
    _exact_str(name, "name")
    _exact_int(config_byte4, "config_byte4", 1 << 128, -(1 << 128))
    _exact_int(config_u32_28, "config_u32_28", 1 << 128, -(1 << 128))
    _exact_str(object_name, "object_name")
    if object_options is not None:
        _exact_str(object_options, "object_options")
    _exact_tables()
    object_present = _present(object_present)
    entry = entry_by_name(name)
    if entry is None:
        return ("error", 1, "Could not find option: " + name)
    flags = effective_flags(name)
    if flags & FLAG_BITS:
        if not object_present:
            if flags & 0x100:
                return ("ok", BSS_NULL_NAME)
            if _byte(config_byte4, "config byte +0x4") != 0:
                return ("ok", "")
            return ("ok", BSS_NULL_NAME)
        # Non-null object: the 0x60bbc15 branch.
        if not (flags & 0x8000) or _dword(config_u32_28, "config +0x28") == 2:
            if object_options is None:
                return ("delegate", "0x60971c0")
            object_options = _text(object_options, "object options")
            # The caller clears copied byte +4 for flags 0x100, then checks
            # the helper output for '=' at 0x60bbd56 when that byte is set.
            if not (flags & 0x100) and _byte(config_byte4, "config byte +0x4") != 0 and "=" not in object_options:
                return ("ok", "")
            return ("ok", object_options)
        if _byte(config_byte4, "config byte +0x4") == 0:
            return ("ok", object_name)
        if not (flags & 0x100):
            return ("ok", "")
        return ("ok", object_name)
    raise ValueError("stored type-22 entries all carry an effective flag-gate bit")
