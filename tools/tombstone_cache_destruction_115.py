"""Model of the node #115 fragmented range-tombstone cache destruction.

Faithful model of the behaviour pinned by
research/work-items/RE-001-tombstone-cache-destruction-115/ (RE-001):
the shared_ptr control-block dispose (0x5f061b0), the unique_ptr<List>
destructor (0x5f0b080), MemTable::~MemTable (0x5f10d40), the
AllocTracker / WriteBufferManager pair (0x605e8a0 / 0x605e860 /
0x606a890), the shared_ptr release chain (0x5f0a290), the
ConcurrentArena destructors (0x5f10180 / 0x5f10d00), the RB-tree erase
helpers (0x5f05b80 / 0x5f06770) and the FlushJobInfo destruction
(0x5ecd650).

All offsets, sizes and flag positions come from the packet's
records.json and the verbatim objdump excerpts. The model is a
state machine over the observable effects (which buffers are freed,
which flags are set, which callees run, in which order); it does not
re-implement the binary.
"""

CACHE_SIZE = 0xE8
CACHE_LIST_OFFSET = 0x38
CACHE_READY_FLAG_OFFSET = 0xB8
CACHE_INDEX_OFFSET = 0xC0
CACHE_END_OFFSET = 0xC8
CACHE_CLEANABLE_OFFSET = 0x98
CACHE_LIST_HEAD_OFFSET = 0x80
CACHE_TREE_OFFSET = 0x60
CACHE_CHAIN_OFFSET = 0xB0

ALLOC_TRACKER_DONE_OFFSET = 0x10
ALLOC_TRACKER_FREED_OFFSET = 0x11
ALLOC_TRACKER_AMOUNT_OFFSET = 0x08

WBM_FIRST_COUNTER_OFFSET = 0x10
WBM_SECOND_COUNTER_OFFSET = 0x18
WBM_CACHE_GATE_OFFSET = 0x20

ARENA_SIZE = 0x9B0
SKIPLIST_REP_SIZE = 0x58
FLUSH_JOB_INFO_SIZE = 0x340
CORE_LOCAL_ARRAY_OFFSET = 0xD10
MEMTABLE_CACHE_OFFSET = 0xCE0
MEMTABLE_FLUSH_JOB_INFO_OFFSET = 0xCD8

MEMTABLE_DTOR_ORDER = [
    "alloc_tracker_free_mem",
    "core_local_array_release",
    "cache_teardown",
    "flush_job_info_destroy",
    "free_c90_chain",
    "memset_c80_array",
    "free_c60",
    "destroy_c40_rwlock_vector",
    "dispose_bf8_bd0_strings",
    "free_ba8_b90_buffers",
    "destroy_b78_vector",
    "destroy_b60_vector",
    "destroy_b40_rbtree",
    "destroy_b18_vector",
    "dispose_ac0_aa0_strings",
    "rep_slot_88_calls",
    "concurrent_arena_destroy",
    "alloc_tracker_dtor",
]

SORT_DEPTH_LIMIT_FACTOR = 2  # introsort depth limit is 2*log2(n)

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
    _exact_int(ALLOC_TRACKER_AMOUNT_OFFSET, "alloc tracker amount offset", 1 << 512, -(1 << 512))
    _exact_int(ALLOC_TRACKER_DONE_OFFSET, "alloc tracker done offset", 1 << 512, -(1 << 512))
    _exact_int(ALLOC_TRACKER_FREED_OFFSET, "alloc tracker freed offset", 1 << 512, -(1 << 512))
    _exact_int(ARENA_SIZE, "arena size", 1 << 512, -(1 << 512))
    _exact_int(CACHE_CHAIN_OFFSET, "cache chain offset", 1 << 512, -(1 << 512))
    _exact_int(CACHE_CLEANABLE_OFFSET, "cache cleanable offset", 1 << 512, -(1 << 512))
    _exact_int(CACHE_END_OFFSET, "cache end offset", 1 << 512, -(1 << 512))
    _exact_int(CACHE_INDEX_OFFSET, "cache index offset", 1 << 512, -(1 << 512))
    _exact_int(CACHE_LIST_HEAD_OFFSET, "cache list head offset", 1 << 512, -(1 << 512))
    _exact_int(CACHE_LIST_OFFSET, "cache list offset", 1 << 512, -(1 << 512))
    _exact_int(CACHE_READY_FLAG_OFFSET, "cache ready flag offset", 1 << 512, -(1 << 512))
    _exact_int(CACHE_SIZE, "cache size", 1 << 512, -(1 << 512))
    _exact_int(CACHE_TREE_OFFSET, "cache tree offset", 1 << 512, -(1 << 512))
    _exact_int(CORE_LOCAL_ARRAY_OFFSET, "core local array offset", 1 << 512, -(1 << 512))
    _exact_int(FLUSH_JOB_INFO_SIZE, "flush job info size", 1 << 512, -(1 << 512))
    _exact_int(MASK64, "mask64", 1 << 512, -(1 << 512))
    _exact_int(MEMTABLE_CACHE_OFFSET, "memtable cache offset", 1 << 512, -(1 << 512))
    _exact_list(MEMTABLE_DTOR_ORDER, "memtable dtor order")
    _exact_pinned(MEMTABLE_DTOR_ORDER, "memtable dtor order")
    _exact_int(MEMTABLE_FLUSH_JOB_INFO_OFFSET, "memtable flush job info offset", 1 << 512, -(1 << 512))
    _exact_int(SKIPLIST_REP_SIZE, "skiplist rep size", 1 << 512, -(1 << 512))
    _exact_int(SORT_DEPTH_LIMIT_FACTOR, "sort depth limit factor", 1 << 512, -(1 << 512))
    _exact_int(WBM_CACHE_GATE_OFFSET, "wbm cache gate offset", 1 << 512, -(1 << 512))
    _exact_int(WBM_FIRST_COUNTER_OFFSET, "wbm first counter offset", 1 << 512, -(1 << 512))
    _exact_int(WBM_SECOND_COUNTER_OFFSET, "wbm second counter offset", 1 << 512, -(1 << 512))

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


def _byte_flag(name, value):
    _exact_str(name, "name")
    if type(value) not in (int, bool):
        raise ValueError("value must be an exact flag")
    # A flag byte: only the low byte decides, however spelled.
    if not isinstance(value, int):
        raise ValueError("%s is not a flag byte: %r" % (name, value))
    return bool(value & 0xFF)


def _gate(value):
    if type(value) not in (int, bool):
        raise ValueError("value must be an exact flag")
    # The cache gate at +0x20: a bool in the model, or a qword
    # pointer spelling (zero is no cache).
    if isinstance(value, bool):
        return value
    return _qword("cache gate", value) != 0


def depth_limit(n):
    """libstdc++ __introsort_loop depth limit: 2 * floor(log2(n))."""
    _exact_int(n, "n", 1 << 512, -(1 << 512))
    n = _qword("n", n)
    if n <= 1:
        return -2 if n == 0 else 0
    return 2 * (n.bit_length() - 1)


def sort_index(entries):
    """The index sort: __introsort_loop then __insertion_sort.

    The binary sorts the index of (key, seq) pairs by key, then by
    sequence number; adjacent duplicates are removed afterwards by a
    std::unique-style scan (see dedup_sorted).
    """
    if type(entries) not in (list, tuple):
        raise ValueError("entries must be an exact list or tuple")
    return sorted(entries, key=lambda e: (e[0], e[1]))


def dedup_sorted(entries):
    """std::unique-style adjacent scan over the sorted index."""
    if type(entries) not in (list, tuple):
        raise ValueError("entries must be an exact list or tuple")
    out = []
    for e in entries:
        if not out or out[-1] != e:
            out.append(e)
    return out


class Cache:
    """A FragmentedRangeTombstoneListCache (0xe8 bytes)."""

    def __init__(self, entries=None, index=None, cleanable_head=None,
                 list_head=None, tree=None, chain=None, buffers=None):
        if entries is not None:
            if type(entries) not in (list, tuple):
                raise ValueError("entries must be an exact list or tuple")
        if index is not None:
            if type(index) not in (list, tuple):
                raise ValueError("index must be an exact list or tuple")
        if cleanable_head is not None:
            if type(cleanable_head) is bool or type(cleanable_head) is float or (isinstance(cleanable_head, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(cleanable_head) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
                raise ValueError("cleanable_head must be exact")
        if list_head is not None:
            if type(list_head) is bool or type(list_head) is float or (isinstance(list_head, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(list_head) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
                raise ValueError("list_head must be exact")
        if tree is not None:
            if type(tree) is bool or type(tree) is float or (isinstance(tree, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(tree) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
                raise ValueError("tree must be exact")
        if chain is not None:
            if type(chain) is bool or type(chain) is float or (isinstance(chain, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(chain) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
                raise ValueError("chain must be exact")
        if buffers is not None:
            _exact_dict(buffers, "buffers")
        # entries=None models a null List* (control-block +0x38 is null):
        # the dispose returns without freeing anything.
        self.entries = None if entries is None else list(entries)
        self.index = list(index if index is not None
                          else (self.entries or []))
        self.flag_set = False
        self.cleanable_head = cleanable_head or []
        self.list_head = list_head or []
        self.tree = tree
        self.chain = chain or []
        self.buffers = dict(buffers or {})
        self.freed = False
        self.invoked = []

    def invoke_entry_dtor(self, entry):
        if type(entry) is bool or type(entry) is float or (isinstance(entry, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(entry) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("entry must be exact")
        self.invoked.append(entry)


def dispose(cache, flag_set):
    """The 0x5f061b0 dispose. Returns the trace of observable steps."""
    _exact_obj(cache, "cache")
    if type(flag_set) not in (int, bool):
        raise ValueError("flag_set must be an exact flag")
    trace = []
    if cache.entries is None:
        return ["return_null_list"]  # flag byte unread on this arm
    if _byte_flag("flag_set", flag_set):
        trace.append("sort_dedup_invoke")
        cache.flag_set = False
        cache.index = dedup_sorted(sort_index(cache.index))
        for entry in cache.index:
            cache.invoke_entry_dtor(entry)
        cache.chain = []
        trace.append("chain_walked")
    else:
        trace.append("free_array")
    trace.append("free_index_array")
    trace.append("do_cleanup")
    for fn in cache.cleanable_head:
        fn()
    trace.append("walk_0x80_list")
    cache.list_head = []
    trace.append("release_0x60_tree")
    cache.tree = None
    trace.append("free_buffers")
    cache.buffers = {}
    trace.append("delete_0xe8")
    cache.freed = True
    return trace


def unique_ptr_list_dtor(cache, flag_set):
    """The 0x5f0b080 unique_ptr<List> destructor.

    Structurally identical to dispose() except the owner-load offset
    (cache at owner +0x00 instead of control-block +0x38); the same
    flag-gated teardown runs.
    """
    _exact_obj(cache, "cache")
    if type(flag_set) not in (int, bool):
        raise ValueError("flag_set must be an exact flag")
    return dispose(cache, flag_set)


class WriteBufferManager:
    """WriteBufferManager with the two counters and the cache gate."""

    def __init__(self, first=0, second=0, has_cache=False):
        _exact_int(first, "first", 1 << 512, -(1 << 512))
        _exact_int(second, "second", 1 << 512, -(1 << 512))
        if type(has_cache) not in (int, bool):
            raise ValueError("has_cache must be an exact flag")
        self.first = first
        self.second = second
        self.has_cache = has_cache
        self.cache_freed = False
        self.stall_checked = False

    def free_mem(self, amount):
        """WriteBufferManager::FreeMem (0x606a890)."""
        _exact_int(amount, "amount", 1 << 512, -(1 << 512))
        if _gate(self.has_cache):
            self.cache_freed = True
            self.stall_checked = True
            return "free_mem_with_cache"  # amount unread on this arm
        first = _qword("first counter", self.first)
        if first != 0:
            # Atomic sub at qword width; amount read only here.
            self.first = (first - _qword("amount", amount)) & MASK64
        self.stall_checked = True
        return "atomic_sub_first"

    def done_allocating_amount(self, amount):
        """The 0x606a110 helper: atomic sub of the second counter."""
        _exact_int(amount, "amount", 1 << 512, -(1 << 512))
        if _qword("first counter", self.first) != 0:
            second = _qword("second counter", self.second)
            self.second = (second - _qword("amount", amount)) & MASK64
            return "atomic_sub_second"
        return "no_manager"  # amount/second unread on this arm


class AllocTracker:
    """AllocTracker with the +0x10 done and +0x11 freed flags."""

    def __init__(self, manager=None, amount=0):
        if manager is not None:
            _exact_obj(manager, "manager")
        _exact_int(amount, "amount", 1 << 512, -(1 << 512))
        self.manager = manager
        self.amount = amount
        self.done = False
        self.freed = False

    def done_allocating(self):
        """AllocTracker::DoneAllocating (0x605e860)."""
        if self.manager is None:
            return "no_manager"
        if _byte_flag("done", self.done):
            return "already_done"
        if _qword("first counter", self.manager.first) != 0 \
                or _gate(self.manager.has_cache):
            self.manager.done_allocating_amount(self.amount)
        self.done = True
        return "done"

    def free_mem(self):
        """AllocTracker::FreeMem (0x605e8a0)."""
        if not _byte_flag("done", self.done):
            self.done_allocating()
        if self.manager is None:
            return "no_manager"
        if _byte_flag("freed", self.freed):
            return "already_freed"
        if _qword("first counter", self.manager.first) != 0 \
                or _gate(self.manager.has_cache):
            self.manager.free_mem(self.amount)
        self.freed = True
        return "freed"


class SharedPtrChain:
    """The shared_ptr release chain: array element -> inner dispose ->
    Cache control block -> Cache dispose -> List teardown."""

    def __init__(self, cache, use_count=1, weak_count=1):
        _exact_obj(cache, "cache")
        _exact_int(use_count, "use_count", 1 << 512, -(1 << 512))
        _exact_int(weak_count, "weak_count", 1 << 512, -(1 << 512))
        self.cache = cache
        self.use_count = use_count
        self.weak_count = weak_count
        self.destroyed = False

    def inner_dispose(self):
        """The 0x5f0a290 inner control-block dispose."""
        # Packed count halves are dwords (0x100000001 == (1, 1)).
        use = _dword("use_count", self.use_count)
        weak = _dword("weak_count", self.weak_count)
        if use == 0 and weak == 0:
            return "already_released"
        if use == 1 and weak == 1:
            self.use_count = 0
            self.weak_count = 0
            trace = dispose(self.cache, flag_set=self.cache.flag_set)
            self.destroyed = True
            return ["cache_dispose"] + trace + ["cache_destroy"]
        self.use_count = (use - 1) & 0xFFFFFFFF
        self.weak_count = weak
        return "decremented"


def rb_erase(nodes, node_size):
    """RB-tree erase (0x5f05b80 for 0x30-byte nodes, 0x5f06770 for
    0x60-byte nodes): recurse on the right child, dispose the value
    strings inline, delete the node, move to the left child."""
    if nodes is not None:
        _exact_dict(nodes, "nodes")
    _exact_int(node_size, "node_size", 1 << 512, -(1 << 512))
    freed = []

    def erase(node):
        if node is None:
            return
        erase(node.get("right"))
        freed.append(node["id"])
        erase(node.get("left"))

    erase(nodes)
    return freed


def destroy_flush_job_info(info):
    """The 0x5ecd650 unique_ptr<FlushJobInfo> destructor: 13 strings,
    two maps at +0x2d0/+0x300 (0x60-byte nodes), one vector at +0x328
    of 0x38-byte elements."""
    _exact_dict(info, "info")
    trace = []
    for name in info.get("strings", []):
        trace.append("dispose_string:" + name)
    for name in info.get("maps", []):
        trace.append("erase_map:" + name)
    for i in range(_qword("vector_len", info.get("vector_len", 0))):
        trace.append("destroy_vector_element:%d" % i)
    trace.append("delete_0x340")
    return trace


def memtable_dtor_order():
    """The MemTable::~MemTable member-destruction order (0x5f10d40)."""
    return list(MEMTABLE_DTOR_ORDER)


def concurrent_arena_d1(arena):
    """ConcurrentArena D1 (0x5f10180): install the Arena vtable, call
    Arena::~Arena(this+0x60), operator delete[] on *(this+0x48)."""
    _exact_dict(arena, "arena")
    trace = ["install_arena_vtable", "arena_dtor"]
    if arena.get("blocks") is not None:
        trace.append("delete_array_blocks")
    return trace


def concurrent_arena_d0(arena):
    """ConcurrentArena D0 (0x5f10d00): D1, then operator delete this
    with size 0x9b0."""
    _exact_dict(arena, "arena")
    return concurrent_arena_d1(arena) + ["delete_0x9b0"]
