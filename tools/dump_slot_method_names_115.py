"""Model of the vtable-slot method names behind ColumnFamilyOptions::Dump.

RE-001, node #115, artifact SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

This module models the OBSERVABLE behavior pinned by the evidence
packet research/work-items/RE-001-dump-slot-method-names-115/:

* EnvLogger level gate and the two log helpers (0x5fceda0, 0x5fceea0):
  a level-L message is emitted iff L >= log_level_; a level-5
  (HEADER) message is emitted iff 1 >= log_level_ because LogHeader
  re-gates through Logv(INFO_LEVEL).
* AutoRollLogger LogHeader forwards to wrapped slot 4 when its
  wrapped logger is present. Downstream emission remains unresolved.
* Logger Close(): idempotent via the closed_ flag at +0x10.
* GetPrintableOptions() dispatch by concrete TableFactory / Cache
  class (dump lines 7 and 88), including the base-default empty
  string and the blob-cache devirtualization guard.
* Cache Name() dispatch (dump line 87).
* TablePropertiesCollectorFactory ToString() dispatch and the dump's
  devirtualization guard (dump line 62).
* The host gate: the dump runs iff NumberOfColumnFamilies() < 10.
* Configurable::GetOption's "id" special case (slot 15 = GetId).

All addresses and slot numbers come from the packet's vtables.tsv,
guards.tsv and records.json; the model contains no behavior the
packet does not evidence.
"""

ARTIFACT_SHA256 = (
    "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
)

# InfoLogLevel values pinned by the binary (only 1 and 5 appear in the
# slot functions; the names are the v8.1.1 header names).
INFO_LEVEL = 1
HEADER_LEVEL = 5

# The host gate: ColumnFamilyData ctor dumps iff fewer than 10 CFs.
HOST_DUMP_MAX_CFS = 10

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
    _exact_int(ARE_EQUIVALENT, "are equivalent", 1 << 512, -(1 << 512))
    _exact_str(ARTIFACT_SHA256, "artifact sha256")
    _exact_int(BASE_GET_PRINTABLE_OPTIONS, "base get printable options", 1 << 512, -(1 << 512))
    _exact_int(BASE_TOSTRING, "base tostring", 1 << 512, -(1 << 512))
    _exact_int(DUMP, "dump", 1 << 512, -(1 << 512))
    _exact_int(GET_OPTION, "get option", 1 << 512, -(1 << 512))
    _exact_int(GUARD_BLOB_CACHE_GOT, "guard blob cache got", 1 << 512, -(1 << 512))
    _exact_int(GUARD_COLLECTOR_GOT, "guard collector got", 1 << 512, -(1 << 512))
    _exact_int(HEADER_LEVEL, "header level", 1 << 512, -(1 << 512))
    _exact_int(HELPER_LEVELLED, "helper levelled", 1 << 512, -(1 << 512))
    _exact_int(HELPER_NOLEVEL, "helper nolevel", 1 << 512, -(1 << 512))
    _exact_int(HOST_CTOR, "host ctor", 1 << 512, -(1 << 512))
    _exact_int(HOST_DUMP_MAX_CFS, "host dump max cfs", 1 << 512, -(1 << 512))
    _exact_int(INFO_LEVEL, "info level", 1 << 512, -(1 << 512))
    _exact_dict(NAMES, "names")
    _exact_pinned(NAMES, "names")
    _exact_dict(SLOTS, "slots")
    _exact_pinned(SLOTS, "slots")
    _exact_dict(VTABLES, "vtables")
    _exact_pinned(VTABLES, "vtables")

def _exact(value, name, mask=(1 << 64) - 1):
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    _exact_str(name, "name")
    _exact_int(mask, "mask", 1 << 512, -(1 << 512))
    # A native field read exactly: bool/float spellings never
    # alias, wide values wrap to the field width.
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value & mask


def _byte(value, name):
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    _exact_str(name, "name")
    return _exact(value, name, 0xFF)


def _name(value):
    _exact_str(value, "value")
    if type(value) is not str:
        raise ValueError("name must be exact text")
    return value


# Vtable addresses (typeinfo-verified class names in records.json).
VTABLES = {
    "EnvLogger": 0x64CDA68,
    "AutoRollLogger": 0x64D1F00,
    "BlockBasedTableFactory": 0x64D39B8,
    "CuckooTableFactory": 0x64D5CF0,
    "PlainTableFactory": 0x64D6628,
    "Cache": 0x64C8C60,
    "LRUCache": 0x64C89B8,
    "ShardedCache<LRUCacheShard>": 0x64C88B0,
    "ShardedCacheBase": 0x64C8B48,
    "CacheWrapper": 0x64C8DA0,
    "CacheWithSecondaryAdapter": 0x64C8EA0,
    "ChargedCache": 0x64C9E00,
    "CompactOnDeletionCollectorFactory": 0x64D9088,
}

# Slot -> function address, from vtables.tsv.
SLOTS = {
    "EnvLogger": {
        0: 0x5FCFB90, 1: 0x5FCFDE0, 2: 0x5FCC410, 3: 0x5FCC200,
        4: 0x5FCE280, 5: 0x5FCD400, 6: 0x5FCCED0, 7: 0x5FCE130,
        8: 0x5FCC220, 9: 0x5FCC230, 10: 0x5FCEAE0,
    },
    "AutoRollLogger": {
        0: 0x60576B0, 1: 0x6057D00, 2: 0x5FCC410, 3: 0x6057000,
        4: 0x6058770, 5: 0x5FCD400, 6: 0x6057590, 7: 0x6057440,
        8: 0x60552E0, 9: 0x6055280, 10: 0x60551D0,
    },
    "BlockBasedTableFactory": {
        2: 0x609D760, 3: 0x609DC40, 4: 0x60DA1F0, 5: 0x60DB570,
        6: 0x60D8B10, 7: 0x60D74E0, 8: 0x60956F0, 9: 0x609D0E0,
        10: 0x60D7D20, 11: 0x6095710, 12: 0x609DE80, 13: 0x609D980,
        14: 0x60B1D90, 15: 0x5D32A30,
    },
    "CuckooTableFactory": {
        2: 0x609D760, 3: 0x609DC40, 4: 0x615ACA0, 5: 0x6095E70,
        6: 0x6096790, 7: 0x5D2E090, 8: 0x60956F0, 9: 0x609D0E0,
        10: 0x60986B0, 11: 0x6095710, 12: 0x609DE80, 13: 0x609D980,
        14: 0x615AAE0, 15: 0x5D32A30,
    },
    "PlainTableFactory": {
        2: 0x609D760, 3: 0x609DC40, 4: 0x6192D70, 5: 0x6095E70,
        6: 0x6096790, 7: 0x5D2E090, 8: 0x60956F0, 9: 0x609D0E0,
        10: 0x60986B0, 11: 0x6095710, 12: 0x609DE80, 13: 0x609D980,
        14: 0x6192820, 15: 0x5D32A30,
    },
    # Cache classes: only slots 2 (Name) and 25 (GetPrintableOptions)
    # are pinned; slot 2 of the base Cache, ShardedCache,
    # ShardedCacheBase and CacheWrapper is __cxa_pure_virtual.
    "Cache": {25: 0x5D3F6C0},
    "LRUCache": {2: 0x5D3A950, 25: 0x5D3F210},
    "ShardedCache<LRUCacheShard>": {25: 0x5D3F210},
    "ShardedCacheBase": {25: 0x5D3F210},
    "CacheWrapper": {25: 0x5D3F6C0},
    "CacheWithSecondaryAdapter": {2: 0x5D42BB0, 25: 0x5D42460},
    "ChargedCache": {2: 0x5DB68C0, 25: 0x5D3F6C0},
    "CompactOnDeletionCollectorFactory": {
        2: 0x609D760, 3: 0x609DC40, 4: 0x5D32560, 5: 0x6095E70,
        6: 0x6096790, 7: 0x5D2E090, 8: 0x60956F0, 9: 0x609D0E0,
        10: 0x60986B0, 11: 0x6095710, 12: 0x609DE80, 13: 0x609D980,
        14: 0x61F9880, 15: 0x5D32A30, 16: 0x5D2E770, 17: 0x5D2CA00,
        18: 0x5D2CA10, 19: 0x61FB010, 20: 0x61FB370,
    },
}

# Shared Configurable implementations.
GET_OPTION = 0x609D760
ARE_EQUIVALENT = 0x609DC40
BASE_GET_PRINTABLE_OPTIONS = 0x5D3F6C0  # returns ""
BASE_TOSTRING = 0x60B1EA0

# Devirtualization guards in the dump.
GUARD_BLOB_CACHE_GOT = 0x64ECD20   # RELATIVE -> 0x5D3F6C0
GUARD_COLLECTOR_GOT = 0x64EDCA8    # RELATIVE -> 0x60B1EA0

# The dump and its sole host.
DUMP = 0x60B50C0
HOST_CTOR = 0x5D954B0
HELPER_LEVELLED = 0x5FCEDA0
HELPER_NOLEVEL = 0x5FCEEA0

# Name() literals.
NAMES = {
    "BlockBasedTableFactory": "BlockBasedTable",
    "LRUCache": "LRUCache",
    "ChargedCache": "ChargedCache",
    "CompactOnDeletionCollectorFactory": "CompactOnDeletionCollector",
}


def vtable_slot(class_name, slot):
    """Function address at `slot` of `class_name`'s vtable."""
    _exact_str(class_name, "class_name")
    _exact_int(slot, "slot", 1 << 512, -(1 << 512))
    _exact_tables()
    _name(class_name)
    if type(slot) is not int or slot not in SLOTS[class_name]:
        raise ValueError("slot must be an exact recorded index")
    return SLOTS[class_name][slot]


def logger_gate(level, log_level):
    """True iff a level-`level` message passes the logger's gate.

    Slot 5 (0x5fcd400): `cmp 0x11(%rdi),%sil; jb ret` -- return
    without logging iff level < log_level_. Both sides are bytes:
    the level arrives in sil and log_level_ is the byte at +0x11
    (SetInfoLogLevel stores sil there; GetInfoLogLevel returns it
    movzbl), so bits above the low byte never reach the compare.
    """
    _exact_int(level, "level", 1 << 512, -(1 << 512))
    _exact_int(log_level, "log_level", 1 << 512, -(1 << 512))
    _exact_tables()
    return _byte(level, "level") >= _byte(log_level, "log level")


def helper_levelled(level, log_level):
    """Route of the leveled helper 0x5fceda0 for EnvLogger.

    Returns (path, emitted): path is "skip", "log_header" (slot 3)
    or "logv_levelled" (slot 5).  The helper pre-gates on slot 8
    (skip iff log_level_ > level); level 5 then goes through
    LogHeader, which re-gates through Logv(INFO_LEVEL=1). The
    helper reads the level at byte width throughout: the pre-gate
    is `cmp %bpl,%al; ja` (0x5fcee45, al is slot 8's byte return),
    the header test is `cmp $0x5,%bpl` (0x5fcee4d), and the level
    is forwarded with `movzbl %bpl,%esi` (0x5fcee56).
    """
    _exact_int(level, "level", 1 << 512, -(1 << 512))
    _exact_int(log_level, "log_level", 1 << 512, -(1 << 512))
    level = _byte(level, "level")
    log_level = _byte(log_level, "log level")
    if log_level > level:
        return ("skip", False)
    if level == HEADER_LEVEL:
        return ("log_header", logger_gate(INFO_LEVEL, log_level))
    return ("logv_levelled", True)


def helper_nolevel(log_level):
    """Route of the no-level helper 0x5fceea0 for EnvLogger: always slot 3.

    Returns (path, emitted).  LogHeader forwards to Logv(INFO_LEVEL),
    so the message is emitted iff 1 >= log_level_.
    """
    _exact_int(log_level, "log_level", 1 << 512, -(1 << 512))
    return ("log_header", logger_gate(INFO_LEVEL, log_level))


def autoroll_header_slot(has_wrapped_logger):
    """Selected forwarding slot after AutoRollLogger LogHeader dispatch.

    The body at 0x6057000 returns when this+0xb8 is null. Its non-null
    path calls wrapped slot 4 at 0x60570f8. Downstream emission and
    allocation, lock and formatting outcomes remain unresolved.
    """
    _exact_bool(has_wrapped_logger, "has_wrapped_logger")
    return 4 if has_wrapped_logger else None


def logger_close(closed):
    """Logger::Close() (slot 2, 0x5fcc410).

    Returns (action, new_closed): "close_impl" (calls slot 10) on
    the first call, "ok_noop" (returns Status OK) once closed_.
    closed_ is the byte at +0x10 (`cmpb $0x0,0x10(%rsi)` at
    0x5fcc42c), so only its low byte decides.
    """
    if type(closed) not in (bool, int):
        raise ValueError("closed must be an exact flag byte")
    # closed_ is a byte; bool is its 0/1 spelling.
    if type(closed) is bool:
        closed = int(closed)
    if _byte(closed, "closed"):
        return ("ok_noop", True)
    return ("close_impl", True)


def get_printable_options(class_name):
    """GetPrintableOptions() dispatch (dump lines 7 and 88).

    Returns (function, result): result is "formatted" for the
    per-class formatters, "" for the base default, "delegated" for
    the secondary-adapter wrapper.
    """
    _exact_str(class_name, "class_name")
    _name(class_name)
    fn = SLOTS[class_name][4] if class_name in (
        "BlockBasedTableFactory", "CuckooTableFactory",
        "PlainTableFactory") else SLOTS[class_name][25]
    if fn == BASE_GET_PRINTABLE_OPTIONS:
        return (fn, "")
    if class_name == "CacheWithSecondaryAdapter":
        return (fn, "delegated")
    return (fn, "formatted")


def cache_name(class_name):
    """Name() dispatch (dump line 87).

    Raises ValueError for the base Cache: its slot 2 is
    __cxa_pure_virtual, so calling it aborts.
    """
    _exact_str(class_name, "class_name")
    _name(class_name)
    if class_name == "Cache":
        raise ValueError("base Cache::Name is __cxa_pure_virtual")
    if class_name == "CacheWithSecondaryAdapter":
        return "delegate"
    return NAMES[class_name]


def blob_cache_options(cache_slot25):
    """The dump's line-88 guard: slot 25 vs the base default.

    Returns "" when the cache installs the base GetPrintableOptions
    (0x5d3f6c0), "formatted" otherwise (the dump calls slot 25).
    """
    if type(cache_slot25) is bool or type(cache_slot25) is float or (isinstance(cache_slot25, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(cache_slot25) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("cache_slot25 must be exact")
    if _exact(cache_slot25, "cache slot 25") == BASE_GET_PRINTABLE_OPTIONS:
        return ""
    return "formatted"


def collector_to_string(factory_slot20):
    """The dump's line-62 guard: slot 20 vs the base ToString.

    Returns ("name_fast_path", "slot_14_name") when the factory installs
    the base ToString (the dump then uses the factory's own slot 14 =
    Name), else ("call_slot20", factory_slot20).
    """
    if type(factory_slot20) is bool or type(factory_slot20) is float or (isinstance(factory_slot20, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(factory_slot20) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("factory_slot20 must be exact")
    slot20 = _exact(factory_slot20, "factory slot 20")
    if slot20 == BASE_TOSTRING:
        return ("name_fast_path", "slot_14_name")
    return ("call_slot20", slot20)


def collector_to_string_for_class(class_name):
    """ToString() dispatch for a concrete collector factory class."""
    _exact_str(class_name, "class_name")
    _name(class_name)
    return collector_to_string(SLOTS[class_name][20])


def host_dump_gate(num_column_families):
    """The host ctor's gate: Dump runs iff fewer than 10 CFs."""
    _exact_int(num_column_families, "num_column_families", 1 << 512, -(1 << 512))
    return "dump" if _exact(num_column_families,
                            "column family count") < HOST_DUMP_MAX_CFS \
        else "skip"


def get_option_route(name):
    """Configurable::GetOption (0x609d760) routing by option name.

    Returns "get_id" when the name is exactly "id" (the function
    checks size == 2 and the bytes 'i','d', then calls slot 15 =
    GetId), else "generic".
    """
    _exact_str(name, "name")
    if _name(name) == "id":
        return "get_id"
    return "generic"
