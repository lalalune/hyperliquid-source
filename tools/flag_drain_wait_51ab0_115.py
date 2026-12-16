"""Python model of the RE-001 flag-gated drain-and-wait routine 0x5d51ab0 (node #115).

Models only the established control flow from
research/work-items/RE-001-flag-drain-wait-51ab0-115/: the routine takes
one argument, a holder pointer in rdi, and returns nothing. Its
observable outcome is the sequence of lock, teardown, wait and unlock
operations it performs, driven by two flag bytes and one watched field
that other threads write. The drain cycle runs at most once: after it,
0x5d51bbc jumps to the wait-flag test at 0x5d51aeb, not back to the
drain-flag test at 0x5d51ade. Both flags are read as single bytes
(cmpb $0x0 at 0x5d51ade and 0x5d51aeb), and the mutex-lock result is
read as a signed 32-bit value (test %eax,%eax at 0x5d51b40, passed on
as %edi at 0x5d51bf6). The hooks (teardown, wait, lock) are the
points where other threads act: a hook may clear a flag or the watched
field, exactly as another thread would between the routine's own steps.

What is NOT modeled: the internals of the teardown callee 0x5fcbe20
(called with H+0xd40, return ignored), of the lock-shaped callees, or
of the condition-variable wait; the unwind landing pads other
than the wait landing at 0x5d51bc1, which unlocks the
H+0x14e0 mutex when the wait frame owns it and resumes
unwinding, so a throwing wait unlocks and propagates; the
stack canary check, which passes on every normal return.
"""

ADDRESS = 0x5D51AB0
SIZE_BYTES = 357

LOCK_SLOT = 0x700
FLAG_DRAIN = 0x489
FLAG_WAIT = 0x48A
TEARDOWN_ARG = 0xD40
CONDVAR_OFFSET = 0x14B0
MUTEX_OFFSET = 0x14E0
WATCHED_OFFSET = 0x1508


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
    _exact_int(ADDRESS, "address", 1 << 512, -(1 << 512))
    _exact_int(CONDVAR_OFFSET, "condvar offset", 1 << 512, -(1 << 512))
    _exact_int(FLAG_DRAIN, "flag drain", 1 << 512, -(1 << 512))
    _exact_int(FLAG_WAIT, "flag wait", 1 << 512, -(1 << 512))
    _exact_int(LOCK_SLOT, "lock slot", 1 << 512, -(1 << 512))
    _exact_int(MUTEX_OFFSET, "mutex offset", 1 << 512, -(1 << 512))
    _exact_int(SIZE_BYTES, "size bytes", 1 << 512, -(1 << 512))
    _exact_int(TEARDOWN_ARG, "teardown arg", 1 << 512, -(1 << 512))
    _exact_int(WATCHED_OFFSET, "watched offset", 1 << 512, -(1 << 512))

def _flag_byte(value):
    """The single byte the binary's cmpb reads; bools are 0/1.

    A float/str spelling never aliases the byte, and a wide
    spelling reads at byte width (0x100 is the clear byte).
    """
    if type(value) not in (bool, int):
        raise ValueError("value must be an exact flag byte")
    _exact_tables()
    if type(value) is bool:
        return int(value)
    if type(value) is not int:
        raise ValueError("flag must be an exact byte")
    return value & 0xFF


def _signed32(value):
    """The signed 32-bit value held in %eax / passed in %edi."""
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    if type(value) is not int:
        raise ValueError("errno must be an exact dword")
    value &= 0xFFFFFFFF
    return value - (1 << 32) if value >= (1 << 31) else value


class Holder:
    """The holder's fields the routine reads; other threads write them."""

    def __init__(self, flag_drain=False, flag_wait=False, watched=None):
        if type(flag_drain) not in (bool, int):
            raise ValueError("flag_drain must be an exact flag byte")
        if type(flag_wait) not in (bool, int):
            raise ValueError("flag_wait must be an exact flag byte")
        if watched is not None:
            if type(watched) is bool or type(watched) is float or (isinstance(watched, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(watched) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
                raise ValueError("watched must be exact")
        self.flag_drain = flag_drain
        self.flag_wait = flag_wait
        self.watched = watched


class DrainWait:
    """The routine's control flow, with hooks for the outside world.

    Hooks, all optional:
      on_teardown() -- called for each drain iteration (the 0x5fcbe20 call)
      on_wait() -- called for each condition-variable wait
      on_mutex_lock() -- returns an errno (0 means the lock was acquired)
      on_mutex_unlock(), on_lock_700(), on_unlock_700() -- lock operations
    Every observable step is also appended to `trace` in order.
    """

    def __init__(self, on_teardown=None, on_wait=None, on_mutex_lock=None,
                 on_mutex_unlock=None, on_lock_700=None, on_unlock_700=None):
        if on_teardown is not None:
            _exact_callable(on_teardown, "on_teardown")
        if on_wait is not None:
            _exact_callable(on_wait, "on_wait")
        if on_mutex_lock is not None:
            _exact_callable(on_mutex_lock, "on_mutex_lock")
        if on_mutex_unlock is not None:
            _exact_callable(on_mutex_unlock, "on_mutex_unlock")
        if on_lock_700 is not None:
            _exact_callable(on_lock_700, "on_lock_700")
        if on_unlock_700 is not None:
            _exact_callable(on_unlock_700, "on_unlock_700")
        self.on_teardown = on_teardown or (lambda: None)
        self.on_wait = on_wait or (lambda: None)
        self.on_mutex_lock = on_mutex_lock or (lambda: 0)
        self.on_mutex_unlock = on_mutex_unlock or (lambda: None)
        self.on_lock_700 = on_lock_700 or (lambda: None)
        self.on_unlock_700 = on_unlock_700 or (lambda: None)
        self.trace = []

    def run(self, holder):
        """Run the routine to its normal return; returns None."""
        _exact_obj(holder, "holder")
        # Entry: call the five-byte no-op stub 0x60d5390 on H+0x700.
        self.trace.append(("entry_noop", LOCK_SLOT))
        # Drain path: if the drain flag byte reads nonzero, release
        # the H+0x700 lock, run the teardown on H+0xd40, re-acquire
        # the lock, then test the wait flag (0x5d51bbc jumps to
        # 0x5d51aeb): the cycle runs at most once, even when the
        # drain flag stays set.
        if _flag_byte(holder.flag_drain):
            self.trace.append(("unlock", LOCK_SLOT))
            self.on_unlock_700()
            self.trace.append(("teardown", TEARDOWN_ARG))
            self.on_teardown()
            self.trace.append(("lock", LOCK_SLOT))
            self.on_lock_700()
        # Wait path: tested whether or not the drain cycle ran.
        if not _flag_byte(holder.flag_wait):
            return None
        if holder.watched is None:
            return None
        errno = _signed32(self.on_mutex_lock())
        self.trace.append(("mutex_lock", MUTEX_OFFSET, errno))
        if errno != 0:
            # Landing at 0x5d51be6: the system-error thrower; no
            # normal return, no wait, no unlock.
            self.trace.append(("throw_system_error", errno))
            raise SystemError(errno)
        try:
            while holder.watched is not None:
                self.trace.append(("condvar_wait", CONDVAR_OFFSET))
                self.on_wait()
        except Exception:
            self.trace.append(("mutex_unlock", MUTEX_OFFSET))
            self.on_mutex_unlock()
            raise
        self.trace.append(("mutex_unlock", MUTEX_OFFSET))
        self.on_mutex_unlock()
        return None
