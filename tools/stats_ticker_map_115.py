"""Python model of the node #115 StatisticsImpl slot-0xf0
ticker-map fill and the four DB-family vtables behind the
DBImpl rebuild (RE-001-stats-ticker-map-115).

Models, from the pinned excerpts:
  * StatisticsImpl slot 0xf0, 0x6076030 (vtable 0x64d2d88,
    slot 0xf0; the next slot after ToString at 0xe8):
    fills a caller-supplied std::map<std::string, uint64_t>
    with one (ticker name -> shard-summed count) entry per
    entry of the BSS ticker vector at 0x6506260, and returns
    true; a null map pointer returns false without locking.
    The old map contents are freed first (every node via the
    recursive _Rb_tree::_M_erase 0x60700d0, heap string
    buffers freed when not SSO, nodes freed as 0x48 bytes),
    the header is re-initialised (root null, left/right =
    &header, count 0), the mutex at this+0x38 is locked via
    0x60d5230 and unlocked via 0x60d52f0. Each ticker id is
    summed by 0x6070430 (same getter ToString uses), the name
    is built into a std::string (SSO at <=15 chars, heap via
    _M_create above that; a null name throws logic_error
    "basic_string: construction from null is not valid"),
    and the pair is inserted through the inlined RB-tree
    lower_bound + _Rb_tree_insert_and_rebalance; an existing
    key keeps its node and takes the new summed value
    (last duplicate wins). On exception the temp string is
    disposed and the mutex is unlocked by the shared cleanup
    fragment 0x6075ff6..0x607602a, then unwinding resumes.
  * ticker sum 0x6070430 (re-shipped from #3362): the count
    for one ticker is the sum over 2**shard_bits shards of
    the u64 at shard_base + shard*0xce40 + ticker*8.
  * DBImpl rebuild 0x5d58720 (#3362): 233 bytes, locks
    db+0x700 via the instrumented acquire 0x606ca40, builds
    a temp via 0x60c2e20, copies the statistics shared_ptr
    into DB+0x548, unlocks. It has no direct callers; it is
    reached only through vtable slot 0x2d0 of four
    151-slot DB-family vtables, none of which overrides it:
    DBImpl 0x64c9368, DBImplReadOnly 0x64cb0e0,
    CompactedDBImpl 0x64cb5c0, DBImplSecondary 0x64cbbc0.
    The override map (slots where each subclass differs
    from DBImpl) is pinned below; the full 151-slot tables
    live in the packet's vtables.tsv, re-derived from
    relocations.txt by verify.py.

Conventions: counts are u64 (masked to 64 bits). The map is
a std::map, so iteration order is key-sorted; the model
keeps a plain dict and exposes sorted items for that order.
"""

SHARD_STRIDE = 0xCE40
TICKER_VECTOR = 0x6506260
TICKER_ENTRY_SIZE = 0x28
STATISTICS_VTABLE = 0x64D2D88
SLOT_F0 = 0xF0
SLOT_F0_ROUTINE = 0x6076030
TICKER_GETTER = 0x6070430
TREE_ERASE = 0x60700D0
MUTEX_OFFSET = 0x38
LOGIC_ERROR_MESSAGE = "basic_string: construction from null is not valid"

REBUILD = 0x5D58720
REBUILD_SLOT = 0x2D0
DB_VTABLE_SLOTS = 151

# class name -> (vtable address, typeinfo, base typeinfo)
DB_VTABLES = {
    "DBImpl": (0x64C9368, "N7rocksdb6DBImplE", "N7rocksdb2DBE"),
    "DBImplReadOnly": (0x64CB0E0, "N7rocksdb14DBImplReadOnlyE",
                       "N7rocksdb6DBImplE"),
    "CompactedDBImpl": (0x64CB5C0, "N7rocksdb15CompactedDBImplE",
                        "N7rocksdb6DBImplE"),
    "DBImplSecondary": (0x64CBBC0, "N7rocksdb15DBImplSecondaryE",
                        "N7rocksdb6DBImplE"),
}

# Slots where each subclass vtable differs from DBImpl's, as
# (slot offset -> subclass routine). Every other slot is
# inherited unchanged, including slot 0x2d0 -> 0x5d58720.
DB_OVERRIDES = {
    "DBImplReadOnly": {
        0x010: 0x5E6E0D0, 0x018: 0x5E6E0F0, 0x050: 0x5E6E790,
        0x070: 0x5E6E710, 0x078: 0x5E6E690, 0x098: 0x5E6E610,
        0x0C8: 0x5E6E590, 0x0E0: 0x5E6E510, 0x0F0: 0x5E6E080,
        0x108: 0x5E704C0, 0x198: 0x5E71580, 0x1A8: 0x5E71920,
        0x228: 0x5E6E490, 0x250: 0x5E6E410, 0x2E8: 0x5E6E390,
        0x308: 0x5E6E310, 0x328: 0x5E6E290, 0x340: 0x5E6E210,
        0x388: 0x5E74150, 0x3A0: 0x5E6E190, 0x3B8: 0x5E6E110,
        0x4A0: 0x5E6E060,
    },
    "CompactedDBImpl": {
        0x010: 0x5E74220, 0x018: 0x5E74240, 0x050: 0x5E747E0,
        0x070: 0x5E74760, 0x078: 0x5E746E0, 0x0C8: 0x5E74660,
        0x0E0: 0x5E745E0, 0x0F0: 0x5E741D0, 0x108: 0x5E76160,
        0x128: 0x5E748E0, 0x138: 0x5E76FB0, 0x228: 0x5E74560,
        0x2E8: 0x5E744E0, 0x308: 0x5E74460, 0x328: 0x5E743E0,
        0x340: 0x5E74360, 0x388: 0x5E7A4F0, 0x3A0: 0x5E742E0,
        0x3B8: 0x5E74260, 0x4A0: 0x5E741B0,
    },
    "DBImplSecondary": {
        0x010: 0x5E7BD20, 0x018: 0x5E7BEA0, 0x050: 0x5E7ADD0,
        0x070: 0x5E7AD50, 0x078: 0x5E7ACD0, 0x098: 0x5E7AC50,
        0x0C8: 0x5E7ABD0, 0x0E0: 0x5E7AB50, 0x0F0: 0x5E7D920,
        0x108: 0x5E7D970, 0x198: 0x5E7DAC0, 0x1A8: 0x5E807E0,
        0x228: 0x5E7AAD0, 0x238: 0x5E7AA50, 0x248: 0x5E7A9D0,
        0x250: 0x5E7A950, 0x2E8: 0x5E7A8D0, 0x308: 0x5E7A850,
        0x328: 0x5E7A7D0, 0x340: 0x5E7A750, 0x388: 0x5E7A6D0,
        0x3A0: 0x5E7A650, 0x468: 0x5E84A80, 0x498: 0x5E85100,
        0x4A0: 0x5E7A560, 0x4A8: 0x5E846D0, 0x4B0: 0x5E7A640,
    },
}


class LogicError(Exception):
    pass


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
    _exact_dict(DB_OVERRIDES, "db overrides")
    _exact_pinned(DB_OVERRIDES, "db overrides")
    _exact_dict(DB_VTABLES, "db vtables")
    _exact_pinned(DB_VTABLES, "db vtables")
    _exact_int(DB_VTABLE_SLOTS, "db vtable slots", 1 << 512, -(1 << 512))
    _exact_str(LOGIC_ERROR_MESSAGE, "logic error message")
    _exact_int(MUTEX_OFFSET, "mutex offset", 1 << 512, -(1 << 512))
    _exact_int(REBUILD, "rebuild", 1 << 512, -(1 << 512))
    _exact_int(REBUILD_SLOT, "rebuild slot", 1 << 512, -(1 << 512))
    _exact_int(SHARD_STRIDE, "shard stride", 1 << 512, -(1 << 512))
    _exact_int(SLOT_F0, "slot f0", 1 << 512, -(1 << 512))
    _exact_int(SLOT_F0_ROUTINE, "slot f0 routine", 1 << 512, -(1 << 512))
    _exact_int(STATISTICS_VTABLE, "statistics vtable", 1 << 512, -(1 << 512))
    _exact_int(TICKER_ENTRY_SIZE, "ticker entry size", 1 << 512, -(1 << 512))
    _exact_int(TICKER_GETTER, "ticker getter", 1 << 512, -(1 << 512))
    _exact_int(TICKER_VECTOR, "ticker vector", 1 << 512, -(1 << 512))
    _exact_int(TREE_ERASE, "tree erase", 1 << 512, -(1 << 512))

def _exact(value, name):
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    _exact_str(name, "name")
    # A native qword field: bool/float spellings never alias.
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value & 0xFFFFFFFFFFFFFFFF


def ticker_sum(shards, shard_bits, ticker):
    """0x6070430: sum over 2**shard_bits shards of the u64 at
    shard_base + shard*0xce40 + ticker*8. `shards` is a list of
    dicts {ticker: count}; missing entries count as 0."""
    if type(shards) not in (list, tuple):
        raise ValueError("shards must be an exact list or tuple")
    _exact_int(shard_bits, "shard_bits", 1 << 512, -(1 << 512))
    _exact_int(ticker, "ticker", 1 << 512, -(1 << 512))
    if type(shard_bits) is not int or shard_bits < 0:
        raise ValueError("shard_bits must be an exact non-negative integer")
    if (1 << shard_bits) > len(shards):
        raise ValueError("shard_bits exceeds the shard list")
    ticker = _exact(ticker, "ticker")
    total = 0
    for shard in range(1 << shard_bits):
        # Shard keys are ticker ids (u64 slot indices): a bool/float
        # key hashes and compares equal to the exact ticker, so
        # scan keys exactly instead of using dict membership.
        for key, count in shards[shard].items():
            if type(key) is not int:
                raise ValueError("ticker key must be an exact integer")
            if key & 0xFFFFFFFFFFFFFFFF == ticker:
                total += _exact(count, "ticker count")
    return total & 0xFFFFFFFFFFFFFFFF


def fill_ticker_map(out, tickers, shards, shard_bits, trace=None):
    """0x6076030 end to end. `out` is a dict or None (the
    caller-supplied map); `tickers` is a list of (ticker_id,
    name) in vector order; `shards` is the per-shard store
    ticker_sum reads; `shard_bits` selects the shard count.
    A None map returns False without locking. Otherwise the
    old contents are cleared, the mutex is locked, every
    ticker is summed and inserted (last duplicate wins),
    the mutex is unlocked and True is returned. A null name
    raises LogicError with the binary's message; the mutex
    is unlocked on that path too (the shared cleanup
    fragment). `trace` records the lock/unlock bracketing
    when supplied."""
    if out is not None:
        _exact_dict(out, "out")
    if type(tickers) not in (list, tuple):
        raise ValueError("tickers must be an exact list or tuple")
    if type(shards) not in (list, tuple):
        raise ValueError("shards must be an exact list or tuple")
    _exact_int(shard_bits, "shard_bits", 1 << 512, -(1 << 512))
    if trace is not None:
        if type(trace) not in (list, tuple):
            raise ValueError("trace must be an exact list or tuple")
    if trace is None:
        trace = []
    if out is None:
        return False
    # Sum (and thereby validate) every ticker before clearing the
    # caller's map, so a malformed count spelling leaves it intact;
    # the null-name logic_error keeps its native clear/lock order.
    sums = [ticker_sum(shards, shard_bits, ticker_id)
            for ticker_id, _name in tickers]
    out.clear()
    trace.append("lock:+0x38")
    try:
        for (_ticker_id, name), total in zip(tickers, sums):
            if name is None:
                raise LogicError(LOGIC_ERROR_MESSAGE)
            out[name] = total
    except LogicError:
        trace.append("unlock:+0x38 (exception path)")
        raise
    trace.append("unlock:+0x38")
    return True


def ticker_map_items(mapping):
    """std::map iteration order: keys sorted."""
    _exact_dict(mapping, "mapping")
    _exact_tables()
    return [(name, mapping[name]) for name in sorted(mapping)]


def rebuild_slot_target(vtable_slots):
    """Slot 0x2d0 of a DB-family vtable: the rebuild routine.
    `vtable_slots` is a {slot offset: target} dict."""
    _exact_dict(vtable_slots, "vtable_slots")
    # Slot offsets are native addresses: a float key such as
    # 720.0 hashes and compares equal to 0x2d0, so scan exactly.
    for key, target in vtable_slots.items():
        if type(key) is not int:
            raise ValueError("slot key must be an exact integer")
        if key == REBUILD_SLOT:
            return target
    raise KeyError(REBUILD_SLOT)


def override_slots(class_name):
    """The slots a DBImpl subclass overrides, as a sorted
    list of offsets."""
    _exact_str(class_name, "class_name")
    return sorted(DB_OVERRIDES[class_name])
