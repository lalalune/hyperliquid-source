"""Python model of node #115's thread-local destructor registration.

RE-001 work item; see
research/work-items/RE-001-thread-local-dtor-registration-115/ for the
evidence packet. The model reproduces the binary behaviour exactly as the
excerpts show it; nothing here is an implementation claim about the
upstream reconstruction.

Layout (TLS slots, relative to %fs:0x0)
----------------------------------------
  -0x1150 guard      0 = active, -1 = registering, 1 = drained
  -0x1148 capacity   fallback vector capacity
  -0x1140 vec_ptr    entry array pointer (8 = Vec::new() dangling pointer)
  -0x1138 count      entry count; entries are 16-byte (t, dtor) pairs
  -0x428  guard_struct_ptr  guard object + 0x10
  -0x420  guard_epoch

register_dtor 0x5ca0d20 (t, dtor):
  fast path — GOT 0x64ec9b0 (__cxa_thread_atexit_impl) non-null: tail-jump
  to it with (dtor, t, 0x64fe448) where 0x64fe448 is the GOT slot holding
  __dso_handle (0x64efa20) itself.
  slow path — guard must be 0 (else panic at 0x5ca0de6); guard = -1;
  key::enable 0x5ca0e20; grow when count == capacity (new capacity =
  max(4, 2 * old), helper 0x5c8b980); append (t, dtor); guard = 0.

key::enable 0x5ca0e20: creates the pthread key once (BSS key var
0x64feda8; destructor function from GOT 0x64fedb0 -> runner 0x5ca53f0),
CAS-installs it (the race loser deletes its spare key), then
pthread_setspecific(key, 1) on every call.

dtor_runner 0x5ca53f0 (pthread-key destructor callback): panics if the
guard is non-zero at entry; drains the vector LIFO (count -= 1; call
vec[count].dtor(vec[count].t)); frees the array and resets
(capacity, vec_ptr, count) to (0, 8, 0); guard += 1; then handles the
guard object at %fs:-0x428 (guard dtor via GOT 0x64dfe58 -> 0x5c98b40
when its refcount hits 0).

Guard object (0x30 bytes, malloc'd by guard_alloc 0x5c9d1f0):
+0x00 refcount = 1, +0x08 = 1, +0x10 epoch from the global counter at
0x6500050, +0x18 = 0, +0x28 = 0. guard_use bumps the refcount and
re-stores guard+0x10 at %fs:-0x428; guard_free clears the first byte of
the string at guard+0x18, invokes the callback at guard+0x20 if
non-null, then lock decq guard+0x08.

Census (callers.tsv): 1153 sites in 604 caller FDEs, 28 distinct
destructors. Two dominant TLS objects: -0x1130 (845 sites, arc-dec
dtors, state byte +0x48) and -0x1180 (287 sites, slice-drop dtors,
state byte +0x20).
"""

# TLS slot offsets relative to %fs:0x0.
GUARD_SLOT = -0x1150
CAPACITY_SLOT = -0x1148
VEC_PTR_SLOT = -0x1140
COUNT_SLOT = -0x1138
GUARD_STRUCT_PTR_SLOT = -0x428
GUARD_EPOCH_SLOT = -0x420

DSO_HANDLE_SLOT = 0x64FE448
DSO_HANDLE = 0x64EFA20
GOT_CXA_THREAD_ATEXIT = 0x64E0510
GOT_CXA_THREAD_ATEXIT_IMPL = 0x64EC9B0
GOT_GROW_ONE = 0x64EC878
GOT_KEY_DTOR_FN = 0x64FEDB0
KEY_VAR = 0x64FEDA8
DANGLING_PTR = 8  # Vec::new() dangling pointer for 8-aligned entries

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
    _exact_int(CAPACITY_SLOT, "capacity slot", 1 << 512, -(1 << 512))
    _exact_int(CENSUS_CALLER_FDES, "census caller fdes", 1 << 512, -(1 << 512))
    _exact_int(CENSUS_DTORS, "census dtors", 1 << 512, -(1 << 512))
    _exact_int(CENSUS_SITES, "census sites", 1 << 512, -(1 << 512))
    _exact_int(COUNT_SLOT, "count slot", 1 << 512, -(1 << 512))
    _exact_int(DANGLING_PTR, "dangling ptr", 1 << 512, -(1 << 512))
    _exact_int(DSO_HANDLE, "dso handle", 1 << 512, -(1 << 512))
    _exact_int(DSO_HANDLE_SLOT, "dso handle slot", 1 << 512, -(1 << 512))
    _exact_int(DTOR_RUNNER, "dtor runner", 1 << 512, -(1 << 512))
    _exact_dict(DTOR_TABLE, "dtor table")
    _exact_pinned(DTOR_TABLE, "dtor table")
    _exact_int(GLOBAL_EPOCH_COUNTER, "global epoch counter", 1 << 512, -(1 << 512))
    _exact_int(GOT_CXA_THREAD_ATEXIT, "got cxa thread atexit", 1 << 512, -(1 << 512))
    _exact_int(GOT_CXA_THREAD_ATEXIT_IMPL, "got cxa thread atexit impl", 1 << 512, -(1 << 512))
    _exact_int(GOT_GROW_ONE, "got grow one", 1 << 512, -(1 << 512))
    _exact_int(GOT_KEY_DTOR_FN, "got key dtor fn", 1 << 512, -(1 << 512))
    _exact_int(GROW_HELPER, "grow helper", 1 << 512, -(1 << 512))
    _exact_int(GROW_ONE, "grow one", 1 << 512, -(1 << 512))
    _exact_int(GUARD_ALLOC, "guard alloc", 1 << 512, -(1 << 512))
    _exact_int(GUARD_EPOCH_SLOT, "guard epoch slot", 1 << 512, -(1 << 512))
    _exact_int(GUARD_FREE, "guard free", 1 << 512, -(1 << 512))
    _exact_int(GUARD_SLOT, "guard slot", 1 << 512, -(1 << 512))
    _exact_int(GUARD_STRUCT_PTR_SLOT, "guard struct ptr slot", 1 << 512, -(1 << 512))
    _exact_int(GUARD_USE, "guard use", 1 << 512, -(1 << 512))
    _exact_int(KEY_ENABLE, "key enable", 1 << 512, -(1 << 512))
    _exact_int(KEY_VAR, "key var", 1 << 512, -(1 << 512))
    _exact_int(REGISTER_DTOR, "register dtor", 1 << 512, -(1 << 512))
    _exact_dict(TLS_OBJECTS, "tls objects")
    _exact_pinned(TLS_OBJECTS, "tls objects")
    _exact_int(VEC_PTR_SLOT, "vec ptr slot", 1 << 512, -(1 << 512))

def _exact(value, name, mask=(1 << 64) - 1):
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    _exact_str(name, "name")
    _exact_int(mask, "mask", 1 << 512, -(1 << 512))
    # A native field read exactly: bool/float spellings never
    # alias, wide values wrap to the field width.
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value & mask


def _count(value, name):
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    _exact_str(name, "name")
    if type(value) is not int or value < 0:
        raise ValueError("%s must be an exact count" % name)
    return value


def _signed(value, name, bits=64):
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    _exact_str(name, "name")
    _exact_int(bits, "bits", 1 << 512, -(1 << 512))
    value = _exact(value, name, (1 << bits) - 1)
    return value - (1 << bits) if value >= (1 << (bits - 1)) else value

GLOBAL_EPOCH_COUNTER = 0x6500050

REGISTER_DTOR = 0x5CA0D20
KEY_ENABLE = 0x5CA0E20
DTOR_RUNNER = 0x5CA53F0
GUARD_ALLOC = 0x5C9D1F0
GUARD_USE = 0x5CA44A0
GUARD_FREE = 0x5C98B40
GROW_ONE = 0x5C8B620
GROW_HELPER = 0x5C8B980

# Census, pinned by research/work-items/RE-001-thread-local-dtor-registration-115/.
CENSUS_SITES = 1153
CENSUS_CALLER_FDES = 604
CENSUS_DTORS = 28
# dtor address -> (shape, state-byte offset, sites)
DTOR_TABLE = {
    0x15B6CA0: ("slice-drop", 0x20, 3),
    0x15B6CC0: ("arc-dec", 0x48, 32),
    0x1619FE0: ("arc-dec-call", 0x08, 1),
    0x16293A0: ("multi-slice-drop", 0xA0, 1),
    0x16F0F10: ("arc-dec", 0x48, 16),
    0x26A0570: ("inner-counter-callback", 0x08, 1),
    0x26A05D0: ("slice-drop", 0x20, 173),
    0x26A05F0: ("arc-dec", 0x48, 76),
    0x2E941A0: ("arc-dec", 0x48, 1),
    0x3F11060: ("inner-counter-callback", 0x08, 1),
    0x3F110C0: ("arc-dec", 0x48, 1),
    0x4752F70: ("oncecell-state", 0x18, 1),
    0x4752FE0: ("delegate-call", 0x38, 1),
    0x4780330: ("slice-drop", 0x20, 2),
    0x4E390E0: ("inner-counter-callback", 0x08, 1),
    0x4E39140: ("arc-dec", 0x48, 68),
    0x4E39190: ("slice-drop", 0x20, 109),
    0x5BB5200: ("global-refcount-dec", 0x28, 1),
    0x5BB9630: ("non-atomic-dec-tail", 0x08, 1),
    0x5BC1830: ("inner-counter-callback", 0x08, 1),
    0x5C7F7D0: ("arc-dec-tail", 0x08, 2),
    0x5C7F7F0: ("call-then-arc-dec", 0x08, 2),
    0x5CCC7E0: ("inner-counter-callback", 0x08, 1),
    0x5CD8510: ("arc-dec-tail", 0x08, 1),
    0x5CDF3E0: ("arc-dec-call", 0x08, 1),
    0x5CDF410: ("arc-dec", 0x48, 651),
    0x5CFFCA0: ("arc-dec-at-0x10", 0x28, 2),
    0x5D00840: ("arc-dec-at-0x10", 0x28, 2),
}
# TLS offset -> (sites, destructor family)
TLS_OBJECTS = {
    -0x1130: (845, "arc-dec"),
    -0x1180: (287, "slice-drop"),
    -0x10E0: (4, "arc-dec-at-0x10"),
    -0x470: (2, "call-then-arc-dec"),
    -0x480: (2, "arc-dec-tail"),
    "caller-passed": (13, "mixed"),
}


class RegistrationPanic(Exception):
    """Raised when register_dtor is called while the guard is non-zero
    (re-entrant registration, or registration after the dtors drained)."""


class RunnerPanic(Exception):
    """Raised when the dtor runner is entered while the guard is non-zero."""


def grow_capacity(old_cap):
    """New capacity from the grow helper 0x5c8b980: max(4, 2 * old)."""
    _exact_int(old_cap, "old_cap", 1 << 512, -(1 << 512))
    return max(4, (2 * _exact(old_cap, "capacity")) & ((1 << 64) - 1))


class KeyState:
    """Models key::enable 0x5ca0e20: the pthread key at BSS 0x64feda8."""

    def __init__(self):
        self.key = 0  # BSS key var, initial 0
        self.setspecific_calls = 0
        self.spare_keys_deleted = 0

    def enable(self):
        """Create the key once (CAS-install); setspecific(key, 1) every time.
        Returns True when this call created the key."""
        key = _exact(self.key, "pthread key", 0xFFFFFFFF)
        calls = _count(self.setspecific_calls, "setspecific calls")
        created = False
        if key == 0:
            self.key = 1  # pthread_key_create; any non-zero key value
            created = True
        self.setspecific_calls = calls + 1
        return created

    def race_loser(self):
        """The losing side of the creation race deletes its spare key."""
        self.spare_keys_deleted = _count(
            self.spare_keys_deleted, "spare keys deleted") + 1


class DtorRegistry:
    """The per-thread fallback registry: the TLS slots at -0x1150..-0x1138
    plus the pthread key that carries the runner."""

    def __init__(self):
        self.guard = 0
        self.capacity = 0
        self.vec_ptr = DANGLING_PTR
        self.entries = []  # list of (t, dtor)
        self.key = KeyState()
        self.freed = False

    @property
    def count(self):
        return len(self.entries)

    def register_dtor(self, t, dtor, impl_present=False):
        """register_dtor 0x5ca0d20. With the libc impl present, dispatches
        to it and returns the (dtor, t, dso_handle) it would be called
        with; otherwise runs the pthread-key fallback."""
        if type(t) is bool or type(t) is float or (isinstance(t, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(t) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("t must be exact")
        _exact_callable(dtor, "dtor")
        if type(impl_present) not in (int, bool):
            raise ValueError("impl_present must be an exact flag")
        if type(impl_present) is not bool:
            impl_present = _exact(impl_present, "impl flag", 0xFF) != 0
        if impl_present:
            return ("fast-path", dtor, t, DSO_HANDLE_SLOT)
        # The guard panic is the native first failure: it fires
        # before capacity/count/key exactness is read. Then every
        # field the slow path touches -- capacity, the entry
        # count (entries must be the exact list the count slot
        # mirrors, never past capacity), and the pthread key --
        # validates before guard is poisoned to -1.
        guard = _signed(self.guard, "guard")
        if guard != 0:
            raise RegistrationPanic(f"guard is {guard}, registration refused")
        capacity = _exact(self.capacity, "capacity")
        if type(self.entries) is not list:
            raise ValueError("entries must be the exact entry list")
        count = _count(len(self.entries), "count")
        if count > capacity:
            raise ValueError("count past capacity")
        _exact(self.key.key, "pthread key", 0xFFFFFFFF)
        _count(self.key.setspecific_calls, "setspecific calls")
        _count(self.key.spare_keys_deleted, "spare keys deleted")
        self.guard = -1
        self.key.enable()
        if count == capacity:
            self.capacity = grow_capacity(capacity)
            self.freed = False
        self.entries.append((t, dtor))
        self.guard = 0
        return ("slow-path", dtor, t, DSO_HANDLE_SLOT)

    def run_dtors(self):
        """dtor_runner 0x5ca53f0: drain LIFO, free the array, reset the
        slots. Returns the list of (dtor, t) calls in the order made."""
        guard = _signed(self.guard, "guard")
        if guard != 0:
            raise RunnerPanic(f"guard is {guard} at runner entry")
        # Every entry validates before the first pop, so a
        # malformed entry cannot half-drain the registry.
        if type(self.entries) is not list:
            raise ValueError("entries must be the exact entry list")
        for entry in self.entries:
            if type(entry) is not tuple or len(entry) != 2 \
                    or not callable(entry[1]):
                raise ValueError("entry must be a (t, dtor) pair")
        calls = []
        while self.entries:
            t, dtor = self.entries.pop()
            calls.append((dtor, t))
            dtor(t)
        self.freed = True
        self.capacity = 0
        self.vec_ptr = DANGLING_PTR
        self.guard = _signed(guard + 1, "guard")
        return calls


class GuardObject:
    """The 0x30-byte guard object (guard_alloc / guard_use / guard_free)."""

    SIZE = 0x30

    def __init__(self, epoch):
        _exact_int(epoch, "epoch", 1 << 512, -(1 << 512))
        self.refcount = 1  # +0x00
        self.second = 1  # +0x08
        self.epoch = _exact(epoch, "epoch")  # +0x10, global counter
        self.string_first_byte = 0  # +0x18
        self.callback = None  # +0x20
        self.extra = 0  # +0x28
        self.callback_calls = []

    @classmethod
    def alloc(cls, epoch_counter):
        """guard_alloc 0x5c9d1f0: malloc(0x30), epoch from the global
        counter, key::enable, guard+0x10 stored at %fs:-0x428."""
        if isinstance(cls, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int, float, bool)) and type(cls) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int, float, bool):
            raise ValueError("cls must be exact")
        _exact_list(epoch_counter, "epoch_counter")
        epoch_counter[0] = (_exact(epoch_counter[0], "epoch counter")
                            + 1) & ((1 << 64) - 1)
        return cls(epoch_counter[0])

    def use(self):
        """guard_use 0x5ca44a0: lock incq (*guard)."""
        self.refcount = (_exact(self.refcount, "refcount") + 1) \
            & ((1 << 64) - 1)

    def free(self):
        """guard_free 0x5c98b40: clear the string's first byte, invoke the
        callback at +0x20 if non-null, lock decq guard+0x08."""
        second = _exact(self.second, "second count")
        _byte = _exact(self.string_first_byte, "string first byte", 0xFF)
        self.string_first_byte = 0
        if self.callback is not None:
            self.callback_calls.append(self.callback)
            self.callback()
        self.second = (second - 1) & ((1 << 64) - 1)


class TlsObject:
    """A thread-local object as a destructor sees it: a byte-addressable
    struct with a state byte, a discriminant qword and a refcounted inner
    object. Field offsets are the ones the destructor bodies use."""

    def __init__(self, state_offset, discriminant=0, refcount=1):
        _exact_int(state_offset, "state_offset", 1 << 512, -(1 << 512))
        _exact_int(discriminant, "discriminant", 1 << 512, -(1 << 512))
        _exact_int(refcount, "refcount", 1 << 512, -(1 << 512))
        self.state_offset = _signed(state_offset, "state offset")
        self.state = 0  # the state byte, 0 = live, 1 = registered, 2 = dropped
        self.discriminant = _exact(discriminant, "discriminant")
        self.refcount = _exact(refcount, "refcount")
        self.dropped_via = None
        self.dropped = False

    def mark_dropped(self):
        self.state = 2

    def arc_dec_drop(self, drop_a, drop_b):
        """The +0x48 arc-dec shape (0x5cdf410 family): mark +0x48 = 2,
        then by the discriminant at +0x08 (2 = already dropped, return;
        0 -> drop_a, 1 -> drop_b) decrement the refcount at +0x10 and
        call the drop helper when it hits 0."""
        if type(drop_a) is bool or type(drop_a) is float or (isinstance(drop_a, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(drop_a) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("drop_a must be exact")
        if type(drop_b) is bool or type(drop_b) is float or (isinstance(drop_b, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(drop_b) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("drop_b must be exact")
        discriminant = _exact(self.discriminant, "discriminant")
        if discriminant not in (0, 1, 2):
            raise ValueError("discriminant must be 0, 1 or 2")
        refcount = _exact(self.refcount, "refcount")
        self.mark_dropped()
        if discriminant == 2:
            return None
        self.refcount = (refcount - 1) & ((1 << 64) - 1)
        if self.refcount == 0:
            self.dropped = True
            self.dropped_via = drop_a if discriminant == 0 else drop_b
            return self.dropped_via
        return None

    def slice_drop(self, count, elem_size=0x38):
        """The +0x20 slice-drop shape: mark +0x20 = 2, drop count
        elements of elem_size bytes starting at +0x10."""
        _exact_int(count, "count", 1 << 512, -(1 << 512))
        _exact_int(elem_size, "elem_size", 1 << 512, -(1 << 512))
        count = _exact(count, "slice count")
        elem_size = _exact(elem_size, "element size")
        self.mark_dropped()
        self.dropped = True
        self.dropped_via = ("slice", count, elem_size)
        return self.dropped_via

    def inner_counter_callback(self, inner_counter, callback):
        """The +0x08 inner-counter shape: old state must be 1, else
        panic; decrement the inner counter at +0x820 and invoke the
        callback at +0x818 when it hits 0."""
        _exact_list(inner_counter, "inner_counter")
        if callback is not None:
            _exact_callable(callback, "callback")
        state = _exact(self.state, "state byte", 0xFF)
        counter = _exact(inner_counter[0], "inner counter")
        if state != 1:
            raise RegistrationPanic(f"inner-counter dtor with state {state}, want 1")
        self.mark_dropped()
        inner_counter[0] = (counter - 1) & ((1 << 64) - 1)
        if inner_counter[0] == 0 and callback is not None:
            callback()
            return True
        return False


def census_summary():
    """The 1153-site census as pinned in callers.tsv / records.json."""
    _exact_tables()
    return {
        "sites": CENSUS_SITES,
        "distinct_caller_fdes": CENSUS_CALLER_FDES,
        "distinct_dtors": CENSUS_DTORS,
        "tls_objects": TLS_OBJECTS,
        "dtor_site_counts": {hex(a): v[2] for a, v in DTOR_TABLE.items()},
    }
