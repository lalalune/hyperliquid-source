"""Model of node #115 StatisticsImpl stats_level_ (RE-001).

The level byte at StatisticsImpl+0x20 is std::atomic<StatsLevel>
(v8.1.1 statistics.h): the ctor writes the header default
kExceptDetailedTimers (3); set_stats_level/get_stats_level are
non-virtual inlines, so the byte has no vtable slot and no other
writer exists in this binary (see the packet census). Nine sites in
eight FDEs read the byte as a gate. This module models the enum, the
four gate shapes and the three instrumented timed-lock helpers, all
against the pinned binary evidence.
"""

# --- StatsLevel (v8.1.1 statistics.h L1079-1117) -------------------------
K_DISABLE_ALL = 0
K_EXCEPT_HISTOGRAM_OR_TIMERS = 1
K_EXCEPT_TIMERS = 2
K_EXCEPT_DETAILED_TIMERS = 3
K_EXCEPT_TIME_FOR_MUTEX = 4
K_ALL = 5

STATS_LEVEL_NAMES = {
    0: "kDisableAll",
    1: "kExceptHistogramOrTimers",
    2: "kExceptTimers",
    3: "kExceptDetailedTimers",
    4: "kExceptTimeForMutex",
    5: "kAll",
}

LEVEL_DEFAULT = K_EXCEPT_DETAILED_TIMERS  # the ctor writes 3
LEVEL_MAX = K_ALL

# --- Pinned binary constants --------------------------------------------
LEVEL_OFFSET = 0x20
CTOR_WRITE_SITE = 0x6071A32
CTOR_WRITE_VALUE = 3
CTOR_FDE = (0x6071A00, 0x6071B60)
STATISTICS_VTABLE = 0x64D2D88
DB_MUTEX_WAIT_MICROS = 52  # Tickers enum order, statistics.h L55-602
TICKER_ID_MAX = 0xB1       # recordTick bound
HIST_ID_MAX = 0x33         # recordHistogram delegate-forward bound

MARKED_FDES = 62
LEVEL_WRITES = 1
LEVEL_READS = 9
MOVB_STORES_BINARY_WIDE = 16889
MOVZBL_LOADS_BINARY_WIDE = 11335
TIMER_CALLS = {"mutex-lock": 244, "condvar-wait": 27,
               "condvar-timedwait": 3, "tls-init": 500,
               "thunk-lock": 2, "thunk-condwait": 2, "thunk-time-math": 1}

# Gate compare immediates, as pinned in the excerpts.
GATE_TICK_LEVEL = 0        # recordTick: level != 0
GATE_HIST_LEVEL = 1        # recordHistogram: level > 1
GATE_FORWARD_LEVEL = 2     # forwarder slot 0xc8: level > 2
GATE_TIMED_LEVEL = 4       # timed-lock helpers: level > 4 (kAll)
GATE_TIMED_CODE = 0x34     # timed path only when code == 52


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
    _exact_tuple(CTOR_FDE, "ctor fde")
    _exact_pinned(CTOR_FDE, "ctor fde")
    _exact_int(CTOR_WRITE_SITE, "ctor write site", 1 << 512, -(1 << 512))
    _exact_int(CTOR_WRITE_VALUE, "ctor write value", 1 << 512, -(1 << 512))
    _exact_int(DB_MUTEX_WAIT_MICROS, "db mutex wait micros", 1 << 512, -(1 << 512))
    _exact_int(GATE_FORWARD_LEVEL, "gate forward level", 1 << 512, -(1 << 512))
    _exact_int(GATE_HIST_LEVEL, "gate hist level", 1 << 512, -(1 << 512))
    _exact_int(GATE_TICK_LEVEL, "gate tick level", 1 << 512, -(1 << 512))
    _exact_int(GATE_TIMED_CODE, "gate timed code", 1 << 512, -(1 << 512))
    _exact_int(GATE_TIMED_LEVEL, "gate timed level", 1 << 512, -(1 << 512))
    _exact_int(HIST_ID_MAX, "hist id max", 1 << 512, -(1 << 512))
    _exact_int(K_ALL, "k all", 1 << 512, -(1 << 512))
    _exact_int(K_DISABLE_ALL, "k disable all", 1 << 512, -(1 << 512))
    _exact_int(K_EXCEPT_DETAILED_TIMERS, "k except detailed timers", 1 << 512, -(1 << 512))
    _exact_int(K_EXCEPT_HISTOGRAM_OR_TIMERS, "k except histogram or timers", 1 << 512, -(1 << 512))
    _exact_int(K_EXCEPT_TIMERS, "k except timers", 1 << 512, -(1 << 512))
    _exact_int(K_EXCEPT_TIME_FOR_MUTEX, "k except time for mutex", 1 << 512, -(1 << 512))
    _exact_int(LEVEL_DEFAULT, "level default", 1 << 512, -(1 << 512))
    _exact_int(LEVEL_MAX, "level max", 1 << 512, -(1 << 512))
    _exact_int(LEVEL_OFFSET, "level offset", 1 << 512, -(1 << 512))
    _exact_int(LEVEL_READS, "level reads", 1 << 512, -(1 << 512))
    _exact_int(LEVEL_WRITES, "level writes", 1 << 512, -(1 << 512))
    _exact_int(MARKED_FDES, "marked fdes", 1 << 512, -(1 << 512))
    _exact_int(MOVB_STORES_BINARY_WIDE, "movb stores binary wide", 1 << 512, -(1 << 512))
    _exact_int(MOVZBL_LOADS_BINARY_WIDE, "movzbl loads binary wide", 1 << 512, -(1 << 512))
    _exact_int(STATISTICS_VTABLE, "statistics vtable", 1 << 512, -(1 << 512))
    _exact_dict(STATS_LEVEL_NAMES, "stats level names")
    _exact_pinned(STATS_LEVEL_NAMES, "stats level names")
    _exact_int(TICKER_ID_MAX, "ticker id max", 1 << 512, -(1 << 512))
    _exact_dict(TIMER_CALLS, "timer calls")
    _exact_pinned(TIMER_CALLS, "timer calls")

def level_name(level):
    _exact_int(level, "level", 1 << 512, -(1 << 512))
    _exact_tables()
    return STATS_LEVEL_NAMES[_level_byte(level)]


def _exact(value, name, mask):
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    _exact_str(name, "name")
    _exact_int(mask, "mask", 1 << 512, -(1 << 512))
    # A native field read exactly: bool/float spellings never alias,
    # wide values wrap to the field width.
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value & mask


def _level_byte(level):
    """The level as the binary reads it: one byte at +0x20 (movzbl)."""
    _exact_int(level, "level", 1 << 512, -(1 << 512))
    return _exact(level, "stats level", 0xFF)


def _dword(value):
    """An id/code as the binary reads it: one dword (%esi/%ebx/cmpl)."""
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    return _exact(value, "id/code", 0xFFFFFFFF)


def _qword(value):
    """An unsigned register or counter at the native qword width."""
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    return _exact(value, "counter", 0xFFFFFFFFFFFFFFFF)


def _double(value, name):
    if type(value) not in (int, float):
        raise ValueError("value must be an exact number")
    _exact_str(name, "name")
    # A native double field: bool spellings never alias 1.0.
    if type(value) not in (int, float):
        raise ValueError("%s must be a number" % name)
    return float(value)


def record_tick_allowed(level, ticker_id):
    """recordTick slot 0xb0 (0x606fba0): level != 0 and id <= 0xb1."""
    _exact_int(level, "level", 1 << 512, -(1 << 512))
    _exact_int(ticker_id, "ticker_id", 1 << 512, -(1 << 512))
    return _level_byte(level) != 0 and _dword(ticker_id) <= TICKER_ID_MAX


def record_hist_allowed(level):
    """recordHistogram slots 0xd8/0xd0: level > 1."""
    _exact_int(level, "level", 1 << 512, -(1 << 512))
    return _level_byte(level) > GATE_HIST_LEVEL


def forwarder_allowed(level):
    """recordInHistogram slot 0xc8 (0x5d48960): level > 2, else return."""
    _exact_int(level, "level", 1 << 512, -(1 << 512))
    return _level_byte(level) > GATE_FORWARD_LEVEL


def timed_lock_allowed(stats_present, clock_present, level, code):
    """The three timed helpers (0x606ca40/0x606ccb0/0x606cf20).

    stats_ and clock_ must be non-null, the level must be kAll
    (level > 4) and the stats code must be DB_MUTEX_WAIT_MICROS (52).
    """
    _exact_bool(stats_present, "stats_present")
    _exact_bool(clock_present, "clock_present")
    _exact_int(level, "level", 1 << 512, -(1 << 512))
    _exact_int(code, "code", 1 << 512, -(1 << 512))
    return (stats_present and clock_present
            and _level_byte(level) > GATE_TIMED_LEVEL
            and _dword(code) == GATE_TIMED_CODE)


class Statistics:
    """A StatisticsImpl as far as the level byte is concerned."""

    def __init__(self, delegate=None):
        if delegate is not None:
            _exact_obj(delegate, "delegate")
        # The ctor (0x6071a00) installs the vtable, writes the level
        # byte to the header default and moves in the delegate pair
        # (both factories pass a zeroed args struct: null delegate).
        self.level = LEVEL_DEFAULT
        self.delegate = delegate
        self.ticks = {}   # ticker id -> accumulated count
        self.hists = {}   # hist id -> list of values

    def set_stats_level(self, level):
        _exact_int(level, "level", 1 << 512, -(1 << 512))
        # Non-virtual inline: relaxed atomic store == plain byte
        # store, so membership is tested on the byte as read.
        level = _level_byte(level)
        if level not in STATS_LEVEL_NAMES:
            raise ValueError("not a StatsLevel: %r" % (level,))
        self.level = level

    def get_stats_level(self):
        # Non-virtual inline: relaxed atomic load == plain byte load.
        return self.level

    def record_tick(self, ticker_id, count=1):
        _exact_int(ticker_id, "ticker_id", 1 << 512, -(1 << 512))
        _exact_int(count, "count", 1 << 512, -(1 << 512))
        ticker_id = _dword(ticker_id)
        if not record_tick_allowed(self.level, ticker_id):
            return False
        # 0x606fbf1 adds %r12 to the ticker with a locked qword add.
        count = _qword(count)
        self.ticks[ticker_id] = _qword(
            self.ticks.get(ticker_id, 0) + count)
        if self.delegate is not None:
            self.delegate.record_tick(ticker_id, count)
        return True

    def record_hist(self, hist_id, value):
        _exact_int(hist_id, "hist_id", 1 << 512, -(1 << 512))
        if type(value) not in (int, float):
            raise ValueError("value must be an exact number")
        hist_id = _dword(hist_id)
        if not record_hist_allowed(self.level):
            return False
        value = _double(value, "histogram value")
        self.hists.setdefault(hist_id, []).append(value)
        if self.delegate is not None and hist_id <= HIST_ID_MAX:
            self.delegate.record_hist(hist_id, value)
        return True

    def record_in_histogram(self, hist_id, value):
        _exact_int(hist_id, "hist_id", 1 << 512, -(1 << 512))
        if type(value) not in (int, float):
            raise ValueError("value must be an exact number")
        # Slot 0xc8 forwarder (0x5d48960): level > 2, else nothing.
        if not forwarder_allowed(self.level):
            return False
        return self.record_hist(hist_id, value)


class FakeClock:
    """The default PosixClock behind the 0x5fe2680 accessor."""

    def __init__(self):
        self.now = 0

    def now_micros(self):
        # The clock reading arrives in %rax (vtable slot 0xa0 call at
        # 606cbd7 / 606ce47): a qword, so it wraps at 64 bits.
        return _qword(self.now)

    def advance(self, micros):
        _exact_int(micros, "micros", 1 << 512, -(1 << 512))
        self.now = _qword(_qword(self.now) + _qword(micros))


class InstrumentedMutex:
    """rocksdb::InstrumentedMutex (0x606ca40), modelled on the binary.

    Layout: mutex (40 B, +0x00), stats_ (+0x28), clock_ (+0x30),
    stats_code_ (+0x38). Lock() times the wait only when the stats
    code is DB_MUTEX_WAIT_MICROS and the level is kAll.
    """

    def __init__(self, stats=None, clock=None, code=0):
        if stats is not None:
            _exact_obj(stats, "stats")
        if clock is not None:
            _exact_obj(clock, "clock")
        _exact_int(code, "code", 1 << 512, -(1 << 512))
        self.stats = stats
        self.clock = clock
        self.code = code
        self.locked = False
        self.wait_micros = 0  # time spent blocked in Lock()

    def lock(self, wait_micros=0):
        if timed_lock_allowed(self.stats is not None,
                              self.clock is not None,
                              self.stats.level if self.stats else 0,
                              self.code):
            # The wait is read only on the timed arm.
            wait_micros = _qword(wait_micros)
            start = _qword(self.clock.now_micros())
            self.clock.advance(wait_micros)
            # 0x606cbf4 tests the saved start after the lock is acquired.
            self.locked = True
            if start == 0:
                return ("plain", 0)
            end = self.clock.now_micros()
            # sub %rbx,%rax at 606cc0a: qword subtraction.
            elapsed = _qword(end - start)
            # 0x606cc50 adds to the enabled perf counter at qword width.
            self.wait_micros = _qword(self.wait_micros + elapsed)
            self.stats.record_tick(self.code, elapsed)
            return ("timed", elapsed)
        self.locked = True
        return ("plain", 0)

    def unlock(self):
        self.locked = False


class InstrumentedCondVar:
    """rocksdb::InstrumentedCondVar (0x606ccb0 Wait, 0x606cf20 TimedWait).

    Layout: cond_ (56 B: 48-B pthread_cond_t + the mutex pointer),
    stats_ (+0x38), clock_ (+0x40), stats_code_ (+0x48).
    """

    def __init__(self, stats=None, clock=None, code=0):
        if stats is not None:
            _exact_obj(stats, "stats")
        if clock is not None:
            _exact_obj(clock, "clock")
        _exact_int(code, "code", 1 << 512, -(1 << 512))
        self.stats = stats
        self.clock = clock
        self.code = code

    def wait(self, wait_micros=0):
        if timed_lock_allowed(self.stats is not None,
                              self.clock is not None,
                              self.stats.level if self.stats else 0,
                              self.code):
            wait_micros = _qword(wait_micros)
            start = _qword(self.clock.now_micros())
            self.clock.advance(wait_micros)
            # Wait at 0x606ce64 and TimedWait at 0x606d04c skip the
            # ending clock read and both counters when the start is zero.
            if start == 0:
                return ("plain", 0)
            # sub %rbx,%rax at 606ce7a: qword subtraction.
            elapsed = _qword(self.clock.now_micros() - start)
            self.stats.record_tick(self.code, elapsed)
            return ("timed", elapsed)
        return ("plain", 0)

    def timed_wait(self, abs_time_us, wait_micros=0):
        _exact_int(abs_time_us, "abs_time_us", 1 << 512, -(1 << 512))
        # The timeout is split by the 0x606cee0 thunk (see
        # split_microseconds); the report is the same as Wait.
        _sec, _rem = split_microseconds(abs_time_us)
        return self.wait(wait_micros)


def split_microseconds(value_us):
    """The 0x60d55f0 time math: value / 1,000,000 and value % 1,000,000.

    The binary does it with the magic 0x431bde82d7b634db; the model
    uses plain division, which the tests cross-check against the
    magic-number computation on seeded inputs. The argument arrives
    in %rsi and is multiplied as a qword (mul %rsi at 0x60d5614), so
    it wraps at 64 bits before the split.
    """
    _exact_int(value_us, "value_us", 1 << 512, -(1 << 512))
    value_us = _qword(value_us)
    return (value_us // 1000000, value_us % 1000000)


def split_microseconds_magic(value_us):
    """The binary's own method: multiply by the magic, shift, subtract."""
    _exact_int(value_us, "value_us", 1 << 512, -(1 << 512))
    value_us = _qword(value_us)
    magic = 0x431BDE82D7B634DB
    q = ((value_us * magic) & ((1 << 128) - 1)) >> 64
    q >>= 0x12
    return (q, value_us - q * 1000000)


class TlsOnce:
    """The 0x606dd10 TLS once-init: first call initializes, later calls
    are no-ops (the byte at %fs:-0x358)."""

    def __init__(self):
        self.initialized = False
        self.calls = 0

    def ensure(self):
        self.calls += 1
        if self.initialized:
            return False
        self.initialized = True
        return True


def build_statistics(delegate=None):
    """Either factory (0x6071ba0 / 0x6077820): new(0x70) + the ctor
    with a zeroed delegate-args struct."""
    if delegate is not None:
        _exact_obj(delegate, "delegate")
    return Statistics(delegate=delegate)
