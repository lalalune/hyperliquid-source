"""Model of node #115 routine 0x5eef8a0: stats-snapshot refresh.

Pinned from the digest-verified node #115 binary
(SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).

The routine takes an owner pointer in rdi and a flag byte in sil.
It reads a subobject pointer from owner+0x128; when that pointer
is null it returns at once. Otherwise, while holding the mutex at
subobject+0x160, it computes a budget, walks the handler chain
(slot +0x98, identity 0x5d4d490), and either fills the snapshot
at subobject+0x188 (progress path) or bumps a no-progress counter
(no-progress path). It then locks the mutex at subobject+0x0,
copies the 312-byte snapshot to the published location at
subobject+0x28 (the string member is assigned, not bitwise
copied), unlocks both mutexes and returns nothing.

Budget (unsigned 64-bit): sil == 0 is slow (500 ns per unit,
180,000,000 ns cap); sil != 0 is fast (10 ns per unit,
10,000,000 ns cap). allowed = min(cap, (counter_hi -
counter_lo) * per_unit) when counter_lo < counter_hi, else
allowed = cap.

Progress: after the slot call returns V, delta = V -
counter_hi (unsigned); when delta < allowed the routine stores
V at counter_lo, fills the snapshot (sequence +1, chain head,
name string name@0x<ptr>#<pid>, four virtual-produced header
values), calls the slot a second time and stores that return at
counter_hi and at snapshot+0x130. Otherwise it increments the
no-progress counter at snapshot+0x124 and publishes the
existing snapshot.

Chain walks: the +0x98 walk follows link+0x20 while the slot
matches the walker, up to four links; the +0xb8 produce walk
follows link+0x38 while the slot matches the identity
0x5d427e0, up to ten links; the +0x70/+0x78 fill chains follow
link+0x38 up to five links. In each walk the first link whose
slot differs is called, or the last link's slot unconditionally.

NOT modelled: what the owner, the subobject, or the snapshot
fields denote beyond the pinned offsets; what any slot handler
or producer computes; what the consumers at 0x5eefda0 and
0x5ef8360 do with the copied snapshot; the exact throw-site
mapping of the three landing pads. A null owner, a null
subobject (modelled as the early-return path), a chain that
ends before a dispatch, or a mutex failure raises in the model
instead of inventing behaviour; the binary would fault on the
same reads.
"""

MASK64 = 0xFFFFFFFFFFFFFFFF

REFRESH = 0x5EEF8A0
FILLER = 0x5EEF380
STRING_MOVE = 0x5EEBB20
PRODUCE_IDENTITY = 0x5D427E0
WALKER = 0x5D4D490
WALKER70 = 0x5D2EFC0
WALKER78 = 0x5D2EF10
CONST_MINUS1 = 0x5D3EF70
CONST_ZERO = 0x5D3EF80
PID_WRAPPER = 0x60D5E80

SLOW_PER_UNIT_NS = 500
SLOW_CAP_NS = 180000000
FAST_PER_UNIT_NS = 10
FAST_CAP_NS = 10000000

SNAPSHOT_SIZE = 312
SNAPSHOT_STRING_OFFSET = 0x20
SNAPSHOT_SEQ_OFFSET = 0x120
SNAPSHOT_NO_PROGRESS_OFFSET = 0x124
SNAPSHOT_HEAD_OFFSET = 0x128
SNAPSHOT_LAST_VALUE_OFFSET = 0x130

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
    _exact_int(CONST_MINUS1, "const minus1", 1 << 512, -(1 << 512))
    _exact_int(CONST_ZERO, "const zero", 1 << 512, -(1 << 512))
    _exact_int(FAST_CAP_NS, "fast cap ns", 1 << 512, -(1 << 512))
    _exact_int(FAST_PER_UNIT_NS, "fast per unit ns", 1 << 512, -(1 << 512))
    _exact_int(FILLER, "filler", 1 << 512, -(1 << 512))
    _exact_int(MASK64, "mask64", 1 << 512, -(1 << 512))
    _exact_int(PID_WRAPPER, "pid wrapper", 1 << 512, -(1 << 512))
    _exact_int(PRODUCE_IDENTITY, "produce identity", 1 << 512, -(1 << 512))
    _exact_int(REFRESH, "refresh", 1 << 512, -(1 << 512))
    _exact_int(SLOW_CAP_NS, "slow cap ns", 1 << 512, -(1 << 512))
    _exact_int(SLOW_PER_UNIT_NS, "slow per unit ns", 1 << 512, -(1 << 512))
    _exact_int(SNAPSHOT_HEAD_OFFSET, "snapshot head offset", 1 << 512, -(1 << 512))
    _exact_int(SNAPSHOT_LAST_VALUE_OFFSET, "snapshot last value offset", 1 << 512, -(1 << 512))
    _exact_int(SNAPSHOT_NO_PROGRESS_OFFSET, "snapshot no progress offset", 1 << 512, -(1 << 512))
    _exact_int(SNAPSHOT_SEQ_OFFSET, "snapshot seq offset", 1 << 512, -(1 << 512))
    _exact_int(SNAPSHOT_SIZE, "snapshot size", 1 << 512, -(1 << 512))
    _exact_int(SNAPSHOT_STRING_OFFSET, "snapshot string offset", 1 << 512, -(1 << 512))
    _exact_int(STRING_MOVE, "string move", 1 << 512, -(1 << 512))
    _exact_int(WALKER, "walker", 1 << 512, -(1 << 512))
    _exact_int(WALKER70, "walker70", 1 << 512, -(1 << 512))
    _exact_int(WALKER78, "walker78", 1 << 512, -(1 << 512))

def _exact(value, name, mask=MASK64):
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    _exact_str(name, "name")
    _exact_int(mask, "mask", 1 << 512, -(1 << 512))
    # A native field read exactly: bool/float spellings never alias,
    # wide values wrap to the field width.
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value & mask


def budget(flag, gap):
    """Return (per_unit_ns, cap_ns, allowed_ns) for a flag byte
    and an entry gap (counter_hi - counter_lo), or None for the
    gap when counter_lo >= counter_hi (allowed is then the cap).
    """
    _exact_int(flag, "flag", 1 << 512, -(1 << 512))
    if gap is not None:
        _exact_int(gap, "gap", 1 << 512, -(1 << 512))
    # cmp $0x1,%sil at 0x5eef8d2/0x5eef8ee: only the low byte
    # participates, so 0x100 is the slow (sil == 0) regime.
    if _exact(flag, "flag byte", 0xFF) == 0:
        per_unit, cap = SLOW_PER_UNIT_NS, SLOW_CAP_NS
    else:
        per_unit, cap = FAST_PER_UNIT_NS, FAST_CAP_NS
    if gap is None:
        allowed = cap
    else:
        allowed = min(cap, (_exact(gap, "counter gap") * per_unit)
                      & MASK64)
    return per_unit, cap, allowed


def is_progress(delta, allowed):
    """True exactly when the new delta is below the budget."""
    _exact_int(delta, "delta", 1 << 512, -(1 << 512))
    _exact_int(allowed, "allowed", 1 << 512, -(1 << 512))
    return _exact(delta, "delta") < _exact(allowed, "allowed budget")


def walk_slots(slots, identity):
    """Walk a chain of slot values; return (index, value) of the
    first slot that differs from identity, or the last link when
    every compared slot matches. `slots` is the link list in
    walk order."""
    if type(slots) not in (list, tuple):
        raise ValueError("slots must be an exact list or tuple")
    _exact_int(identity, "identity", 1 << 512, -(1 << 512))
    if not slots:
        raise ValueError("empty chain")
    identity = _exact(identity, "slot identity")
    exact_last = None
    for index, value in enumerate(slots):
        # Slot values are qwords: a float spelling of the identity
        # must not count as a match, and the value handed back is
        # the exact qword read, never the wider spelling.
        exact_last = _exact(value, "slot value")
        if exact_last != identity:
            return index, exact_last
    return len(slots) - 1, exact_last


def format_name(name, ptr, pid):
    """The filler's ostringstream format: name@0x<ptr>#<pid>."""
    _exact_str(name, "name")
    _exact_int(ptr, "ptr", 1 << 512, -(1 << 512))
    _exact_int(pid, "pid", 1 << 512, -(1 << 512))
    return "%s@0x%x#%d" % (name, _exact(ptr, "pointer"),
                           _exact(pid, "pid", 0xFFFFFFFF))


def move_string(src):
    """Model of 0x5eebb20: move a std::string from source to
    destination. Returns (destination_value, source_value):
    the destination takes the source contents and the source
    becomes empty, for both short (SSO) and heap strings."""
    _exact_str(src, "src")
    return src, ""


def fill_snapshot(seq, chain_head, name, ptr, pid, produce70,
                  produce78, produce88=None, produce80=None):
    """Model of 0x5eef380: reset the snapshot record. The body
    is zeroed, the sequence increments by one, the chain head is
    stored, the name string is built, and the four header values
    come from the slot chains (produce88 defaults to 0 and
    produce80 to -1, the constant identities)."""
    _exact_int(seq, "seq", 1 << 512, -(1 << 512))
    _exact_int(chain_head, "chain_head", 1 << 512, -(1 << 512))
    _exact_str(name, "name")
    _exact_int(ptr, "ptr", 1 << 512, -(1 << 512))
    _exact_int(pid, "pid", 1 << 512, -(1 << 512))
    _exact_int(produce70, "produce70", 1 << 512, -(1 << 512))
    _exact_int(produce78, "produce78", 1 << 512, -(1 << 512))
    if produce88 is not None:
        _exact_int(produce88, "produce88", 1 << 512, -(1 << 512))
    if produce80 is not None:
        _exact_int(produce80, "produce80", 1 << 512, -(1 << 512))
    snapshot = {
        "produce70": _exact(produce70, "produce +0x70"),
        "produce78": _exact(produce78, "produce +0x78"),
        "produce88": 0 if produce88 is None else _exact(
            produce88, "produce +0x88"),
        "produce80": -1 if produce80 is None else _exact(
            produce80, "produce +0x80"),
        "name": format_name(name, ptr, pid),
        "body_zero": True,
        "seq": (_exact(seq, "sequence", 0xFFFFFFFF) + 1) & 0xFFFFFFFF,
        "no_progress": 0,
        "head": _exact(chain_head, "chain head"),
        "last_value": 0,
    }
    return snapshot


def publish_copy(snapshot):
    """Model of the publish copy: a 312-byte copy of the working
    snapshot to the published location, with the string member
    assigned by value, so the published copy is independent of
    later writes to the working snapshot."""
    _exact_dict(snapshot, "snapshot")
    return dict(snapshot)


def refresh_step(state, flag, walk_results, produce, name, ptr, pid):
    """One refresh of the modelled owner state.

    state: dict with subobject_present (bool), counter_lo,
    counter_hi, snapshot (dict or None), published (dict or
    None), no_progress (int), last_value (int).
    walk_results: iterator of successive slot +0x98 returns.
    produce: dict with produce70, produce78, produce88,
    produce80 for the fill (only consumed on the progress path).
    Returns a dict describing the path taken.
    """
    _exact_dict(state, "state")
    _exact_int(flag, "flag", 1 << 512, -(1 << 512))
    if type(walk_results) is bool or type(walk_results) is float or (isinstance(walk_results, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(walk_results) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("walk_results must be exact")
    _exact_dict(produce, "produce")
    _exact_str(name, "name")
    _exact_int(ptr, "ptr", 1 << 512, -(1 << 512))
    _exact_int(pid, "pid", 1 << 512, -(1 << 512))
    if not state["subobject_present"]:
        return {"path": "noop"}
    # Read counters into locals and validate flag/walk before any
    # write-back, so a refused call leaves state untouched.
    counter_lo = _exact(state["counter_lo"], "counter_lo")
    counter_hi = _exact(state["counter_hi"], "counter_hi")
    gap = None
    if counter_lo < counter_hi:
        gap = counter_hi - counter_lo
    _per_unit, _cap, allowed = budget(flag, gap)
    value = _exact(next(walk_results), "walk value")
    state["counter_lo"] = counter_lo
    state["counter_hi"] = counter_hi
    delta = (value - counter_hi) & MASK64
    if not is_progress(delta, allowed):
        state["no_progress"] += 1
        if state["snapshot"] is not None:
            state["snapshot"]["no_progress"] = state["no_progress"]
        state["published"] = publish_copy(state["snapshot"]) \
            if state["snapshot"] is not None else None
        return {"path": "no-progress", "allowed": allowed,
                "delta": delta}
    state["counter_lo"] = value
    seq = state["snapshot"]["seq"] if state["snapshot"] else 0
    state["snapshot"] = fill_snapshot(
        seq, state["head"], name, ptr, pid,
        produce["produce70"], produce["produce78"],
        produce.get("produce88"), produce.get("produce80"))
    state["snapshot"]["no_progress"] = state["no_progress"]
    observed = _exact(next(walk_results), "observed value")
    state["counter_hi"] = observed
    state["snapshot"]["last_value"] = observed
    state["last_value"] = observed
    state["published"] = publish_copy(state["snapshot"])
    return {"path": "progress", "allowed": allowed, "delta": delta,
            "produced": value, "observed": observed}


def caller_flag(caller_flag_value):
    """Both new callers pass the inverted low bit of their own
    flag argument to the refresh routine: xor $0x1,%edx then
    movzbl %dl,%esi (0x5ef03c4/0x5ef03d2, 0x5ef9554/0x5ef9562),
    so only the low byte of the inverted value is passed."""
    _exact_int(caller_flag_value, "caller_flag_value", 1 << 512, -(1 << 512))
    return (_exact(caller_flag_value, "caller flag", 0xFF) ^ 1) & 0xFF
