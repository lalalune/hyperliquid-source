"""Node #115 shard allocation (window 0x5f117a0) — literal model.

The window is the fourth virtual of the outer class whose destructor
pair 0x5f10180/0x5f10d00 was mapped by the destructor-pair packet.
Arguments, as read: rdi = outer object, rsi = size, rdx = quantum,
rcx = logger (the logger is only passed through to AllocateAligned).

Entry rounding: rounded = ((size - 1) | 7) + 1 in 64-bit arithmetic,
so size 0 rounds to 0 (the sub wraps, the or fills, the add wraps).

Entry route: the TLS-shard path runs only when (field +0x40) >> 2 is
at least the rounded size AND the quantum is zero; every other case
takes the global-lock path (byte at this + 0x950, PAUSE spin with
sched_yield once the pause counter passes 100, LOCK CMPXCHG of 1).

Global-lock path: AllocateAligned(member at this + 0x60, rounded,
quantum, logger) via 0x605d7b0; then three snapshot fields are
copied (this + 0x958 <- this + 0x930, this + 0x960 <- this + 0x940,
this + 0x968 <- this + 0x918); the global lock byte is cleared and
the AllocateAligned result is returned.

TLS-shard path: the TLS slot at fs:0 - 0x408 holds a cpuid value;
a nonzero GOT slot 0x64ed7e8 gates a call to the TLS getter
(0x63f13b0) first, otherwise the slot is read directly. When the
cpuid value is zero, the shard-0 remaining field (array + 0x38) is
checked instead: zero takes the fallback path below. The shard
index is cpuid masked to the low (byte at this + 0x50) bits — the
shift count is the x86 CL value, so shift >= 64 uses shift & 63 —
and the shard entry is the array pointer at this + 0x48 plus
index * 64. Each entry is 64 bytes: lock byte at + 0x28, cursor at
+ 0x30, remaining at + 0x38.

A shard whose lock byte is already set is refreshed by the callee
0x605e170(this) (by contract: its internals are not modelled here
and its return becomes the shard entry); the entry lock is then
spun on the same way. A failed LOCK CMPXCHG on an entry lock
re-runs the refresh callee.

Shard bump: when the entry remaining is at least the rounded size,
the result is the old cursor, the cursor advances by the size and
the remaining shrinks by the size, the shard lock is cleared, and
the function returns.

Shard refill (remaining short): the global lock is acquired, then
- snapshot remaining (this + 0x958) at least the size AND the
  member field pair (this + 0x888, this + 0x8a8) equal: the direct
  path — AllocateAligned(member, rounded, 0, logger), then the
  callee 0x5f07200(this) (by contract), the global lock cleared,
  the shard lock cleared, and the AllocateAligned result returned
  with the shard cursor/remaining untouched;
- otherwise the grow path — grow size g from field + 0x40 (F) and
  snapshot remaining (S): g = F when S < F >> 1, g = S when
  F >> 1 <= S < 2 * F, g = 2 * F otherwise; a fresh block is taken
  with AllocateAligned(member, g, 0, 0) and stored as the shard
  cursor; the three snapshot fields are refreshed from the member
  fields; the global lock is cleared; the bump then runs from the
  fresh block (cursor = block + size, remaining = g - size in
  64-bit arithmetic — the window performs no grow >= size check,
  so a grow smaller than the size wraps the remaining literally),
  the shard lock is cleared, and the block start is returned.

Fallback path (cpuid zero and shard-0 remaining zero): when the
global-lock slot is null the window throws system_error code 1;
when the global-lock flag is already set it throws system_error
code 0x23 (35); otherwise it tries the global lock — success takes
the global-lock path, a lost race retries the shard selection.

Cleanup: three landing pads route to a shared cleanup that clears
the global lock byte and conditionally calls the guard-release
callee 0x5f0b5e0 on the shard-lock slot and/or the global-lock
slot (by contract), then resumes unwinding. The LSDA call-site
table is not decoded in this packet.
"""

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
    _exact_int(MASK64, "mask64", 1 << 512, -(1 << 512))

def _exact(value, name, mask=0xFFFFFFFFFFFFFFFF):
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    _exact_str(name, "name")
    _exact_int(mask, "mask", 1 << 512, -(1 << 512))
    # A native field read exactly: bool/float spellings never alias,
    # wide values wrap to the field width.
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value & mask


def round_up8(size):
    """Rounded size exactly as the window computes it (64-bit)."""
    _exact_int(size, "size", 1 << 512, -(1 << 512))
    size = _exact(size, "size")
    return ((((size - 1) & MASK64) | 7) + 1) & MASK64


def entry_route(field40, rounded, quantum):
    """'tls' or 'global' from the entry gate, stated literally."""
    _exact_int(field40, "field40", 1 << 512, -(1 << 512))
    _exact_int(rounded, "rounded", 1 << 512, -(1 << 512))
    _exact_int(quantum, "quantum", 1 << 512, -(1 << 512))
    field40 = _exact(field40, "field +0x40")
    rounded = _exact(rounded, "rounded size")
    quantum = _exact(quantum, "quantum")
    if (field40 >> 2) >= rounded and quantum == 0:
        return "tls"
    return "global"


def shard_index(cpuid, shift):
    """Shard index: cpuid masked to the low (shift & 63) bits."""
    _exact_int(cpuid, "cpuid", 1 << 512, -(1 << 512))
    _exact_int(shift, "shift", 1 << 512, -(1 << 512))
    # The shift count is the byte at this +0x50, read as CL.
    s = _exact(shift, "shift byte", 0xFF) & 63
    cpuid = _exact(cpuid, "cpuid")
    if s == 0:
        return 0
    return cpuid & ((1 << s) - 1)


def grow_size(field40, snapshot_remaining):
    """Grow size g from field +0x40 (F) and snapshot remaining (S)."""
    _exact_int(field40, "field40", 1 << 512, -(1 << 512))
    _exact_int(snapshot_remaining, "snapshot_remaining", 1 << 512, -(1 << 512))
    field40 = _exact(field40, "field +0x40")
    snapshot_remaining = _exact(snapshot_remaining,
                                "snapshot remaining")
    if snapshot_remaining < (field40 >> 1):
        return field40
    if snapshot_remaining < ((2 * field40) & MASK64):
        return snapshot_remaining
    return (2 * field40) & MASK64


def bump_allocate(cursor, remaining, size):
    """Shard bump: None when short, else (result, cursor, remaining)."""
    _exact_int(cursor, "cursor", 1 << 512, -(1 << 512))
    _exact_int(remaining, "remaining", 1 << 512, -(1 << 512))
    _exact_int(size, "size", 1 << 512, -(1 << 512))
    cursor = _exact(cursor, "cursor")
    remaining = _exact(remaining, "remaining")
    size = _exact(size, "size")
    if remaining < size:
        return None
    return (cursor, (cursor + size) & MASK64,
            (remaining - size) & MASK64)


def fallback_decision(lock_slot_null, global_flag_set):
    """Fallback error code, or None when it attempts the lock."""
    _exact_bool(lock_slot_null, "lock_slot_null")
    _exact_bool(global_flag_set, "global_flag_set")
    if lock_slot_null:
        return 1
    if global_flag_set:
        return 0x23
    return None


class Shard:
    """One 64-byte shard entry: lock byte, cursor, remaining."""

    def __init__(self, cursor=0, remaining=0, locked=False):
        _exact_int(cursor, "cursor", 1 << 512, -(1 << 512))
        _exact_int(remaining, "remaining", 1 << 512, -(1 << 512))
        _exact_bool(locked, "locked")
        self.cursor = cursor
        self.remaining = remaining
        self.locked = locked

    def bump(self, size):
        """Bump path; returns the allocated pointer or None."""
        _exact_int(size, "size", 1 << 512, -(1 << 512))
        out = bump_allocate(self.cursor, self.remaining, size)
        if out is None:
            return None
        result, self.cursor, self.remaining = out
        self.locked = False
        return result


class ShardAllocator:
    """Outer-object state for the window, with injected callees.

    arena_allocate(member_offset, size, quantum, logger) models
    0x605d7b0; refresh_shard(obj) models 0x605e170; post_direct(obj)
    models 0x5f07200. Snapshot/member fields are plain integers.
    """

    def __init__(self, field40=0, shards=None, arena_allocate=None,
                 refresh_shard=None, post_direct=None):
        _exact_int(field40, "field40", 1 << 512, -(1 << 512))
        if shards is not None:
            if type(shards) not in (list, tuple):
                raise ValueError("shards must be an exact list or tuple")
        if arena_allocate is not None:
            _exact_callable(arena_allocate, "arena_allocate")
        if refresh_shard is not None:
            _exact_callable(refresh_shard, "refresh_shard")
        if post_direct is not None:
            _exact_callable(post_direct, "post_direct")
        self.field40 = field40
        self.shards = shards if shards is not None else []
        self.arena_allocate = arena_allocate or (lambda *a: 0)
        self.refresh_shard = refresh_shard or (lambda obj: 0)
        self.post_direct = post_direct or (lambda obj: None)
        # Member-arena fields (this + 0x930 / + 0x940 / + 0x918).
        self.member_remaining = 0
        self.member_940 = 0
        self.member_counter = 0
        # Snapshot fields (this + 0x958 / + 0x960 / + 0x968).
        self.snap_remaining = 0
        self.snap_940 = 0
        self.snap_counter = 0
        # Member gate pair (this + 0x888, this + 0x8a8).
        self.gate_a = 0
        self.gate_b = 0
        self.global_locked = False
        self.calls = []

    def _refresh_snapshots(self):
        self.snap_remaining = self.member_remaining
        self.snap_940 = self.member_940
        self.snap_counter = self.member_counter

    def allocate_global(self, rounded, quantum, logger):
        """Global-lock path: allocate, snapshot, unlock, return."""
        _exact_int(rounded, "rounded", 1 << 512, -(1 << 512))
        _exact_int(quantum, "quantum", 1 << 512, -(1 << 512))
        if logger is not None:
            _exact_str(logger, "logger")
        rounded = _exact(rounded, "rounded size")
        quantum = _exact(quantum, "quantum")
        self.global_locked = True
        try:
            # Same callee, same qword result as the shard refill:
            # exact-read before recording a completed allocation.
            result = _exact(
                self.arena_allocate(0x60, rounded, quantum, logger),
                "allocated block")
        except Exception:
            self.global_locked = False
            raise
        self.calls.append(("arena", 0x60, rounded, quantum, logger))
        self._refresh_snapshots()
        self.global_locked = False
        return result

    def allocate_shard(self, shard, size, logger):
        """Shard path for one locked entry; returns the pointer.

        Bump when the entry holds enough; otherwise the refill:
        direct when the snapshot covers the size and the gate pair
        is equal, else grow-and-bump from a fresh block.
        """
        _exact_obj(shard, "shard")
        _exact_int(size, "size", 1 << 512, -(1 << 512))
        if logger is not None:
            _exact_str(logger, "logger")
        if not shard.locked:
            raise ValueError("shard lock must be held on entry")
        size = _exact(size, "size")
        bumped = shard.bump(size)
        if bumped is not None:
            return bumped
        # Snapshot/gate fields are qwords, read only on the refill
        # arm: read into locals before the lock, write back only
        # on success, so a raising allocator leaves them as spelled.
        snap_remaining = _exact(self.snap_remaining,
                                "snapshot remaining")
        gate_a = _exact(self.gate_a, "gate field +0x888")
        gate_b = _exact(self.gate_b, "gate field +0x8a8")
        self.global_locked = True
        try:
            if snap_remaining >= size and gate_a == gate_b:
                result = _exact(
                    self.arena_allocate(0x60, size, 0, logger),
                    "allocated block")
                self.calls.append(("arena", 0x60, size, 0, logger))
                self.snap_remaining = snap_remaining
                self.gate_a = gate_a
                self.gate_b = gate_b
                self.post_direct(self)
                self.calls.append(("post_direct",))
                self.global_locked = False
                shard.locked = False
                return result
            grow = grow_size(self.field40, snap_remaining)
            block = _exact(self.arena_allocate(0x60, grow, 0, 0),
                           "allocated block")
        except Exception:
            self.global_locked = False
            raise
        self.gate_a = gate_a
        self.gate_b = gate_b
        self.calls.append(("arena", 0x60, grow, 0, 0))
        shard.cursor = block
        shard.remaining = grow
        self._refresh_snapshots()
        self.global_locked = False
        # Bump from the fresh block, literally (wrap if grow < size).
        result = shard.cursor
        shard.cursor = (block + size) & MASK64
        shard.remaining = (grow - size) & MASK64
        shard.locked = False
        return result
