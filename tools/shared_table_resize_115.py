"""Python model of node #115 shared-pointer table replace (0x5f0b420).

One whole function from the digest-verified node #115 work binary
(work/hl-node-115.bin, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301):
given an object holding a table of 16-byte shared-pointer entries
(pointer at +0x00, control-block pointer at +0x08), it sizes a fresh
table from std::thread::hardware_concurrency(), allocates and
zero-fills it, and installs it.

Window, in order:

1. Entry zero-store: the object's array field (+0x00) is set to 0
   (0x5f0b431). This happens BEFORE allocation and is the fact the
   rest of the window turns on.
2. Sizing: k = 3 and N = 8 when hardware_concurrency() returns 8 or
   less (including 0); otherwise k is the smallest value >= 4 with
   2**k >= the returned count, and N = 2**k. The log field
   (object + 0x08) is set to k before allocation.
3. Allocation: 16*N + 8 bytes (an 8-byte count header holding N,
   then N zeroed 16-byte entries). When N >> 59 is nonzero the
   window instead calls operator new with -1, which throws; that
   guard is unreachable for a 32-bit hardware_concurrency return
   but present in the code and modelled as a raising guard.
4. Install: the fresh table is stored to the array field. The
   window then loads the "old" array from that same field
   (0x5f0b4b5) — which it zeroed in step 1 — so the load always
   yields null, the release loop and the sized free that follow
   are unreachable from this window, and a previous table, if the
   object ever held one, leaks instead of being released.
5. Allocation failure: the only landing pad covers the operator-new
   call; it destroys the object's current array via helper
   0x5f0a1dc and resumes unwinding — but the array field is
   already null at that point, so the helper is skipped and the
   object is left with array null and log k.

The release loop is modelled separately as release_table(),
exactly as written: entries visited last-to-first; a null control
block skipped; a control block whose combined (use, weak) qword
equals 0x100000001 zeroed and then given the dispose virtual
(+0x10) and the destroy virtual (+0x18) directly; otherwise the
use count decremented (plainly when __libc_single_threaded is
nonzero, with LOCK XADD otherwise) and an old use count of 1
calling the dispose helper 0x5d35070 (dispose virtual, then a
weak-count decrement, then the destroy virtual when the old weak
count was 1). A zero use count wraps to 2**32 - 1 with no call.
That loop is unreachable from replace() but executes for real in
the standalone helper 0x5f0a1dc, whose body is excerpted whole in
this packet; release_table() is the shared semantics of both.

The replace() result dict reports the dropped previous table only
so tests can assert the leak; the real window returns void and
exposes no such value.
"""

MASK32 = (1 << 32) - 1
MASK64 = (1 << 64) - 1
SENTINEL = 0x100000001


class AllocationError(Exception):
    """operator new called with -1 (the N >> 59 guard tripped)."""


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
    _exact_int(MASK32, "mask32", 1 << 512, -(1 << 512))
    _exact_int(MASK64, "mask64", 1 << 512, -(1 << 512))
    _exact_int(SENTINEL, "sentinel", 1 << 512, -(1 << 512))

def size_for_hw(hw):
    """(k, N) for a hardware_concurrency() return value.

    Mirrors the window's branches: hw <= 8 gives k = 3, N = 8;
    otherwise k is the smallest value >= 4 with 2**k >= hw.
    """
    _exact_int(hw, "hw", 1 << 512, -(1 << 512))
    if hw <= 8:
        return (3, 8)
    k = 4
    while (1 << k) < hw:
        k += 1
    return (k, 1 << k)


def allocation_bytes(n):
    """Allocation size for N entries, or raise on the overflow guard."""
    _exact_int(n, "n", 1 << 512, -(1 << 512))
    if n >> 59:
        raise AllocationError("N %d overflows the size guard" % n)
    return 16 * n + 8


class Control:
    """A libstdc++-shaped control block (vtable + use/weak counts)."""

    def __init__(self, use, weak):
        _exact_int(use, "use", 1 << 512, -(1 << 512))
        _exact_int(weak, "weak", 1 << 512, -(1 << 512))
        self.use = use & MASK32
        self.weak = weak & MASK32
        self.dispose_calls = 0
        self.destroy_calls = 0
        self.call_order = []

    def dispose(self):
        self.dispose_calls += 1
        self.call_order.append("dispose")

    def destroy(self):
        self.destroy_calls += 1
        self.call_order.append("destroy")


class Table:
    """A table allocation: header count plus (pointer, control) entries."""

    def __init__(self, header_count, entries):
        _exact_int(header_count, "header_count", 1 << 512, -(1 << 512))
        _exact_list(entries, "entries")
        self.header_count = header_count
        self.entries = entries


class Obj:
    """The object the window operates on: array field + log field."""

    def __init__(self, array=None, log=None):
        if array is not None:
            _exact_obj(array, "array")
        if log is not None:
            _exact_int(log, "log", 1 << 512, -(1 << 512))
        self.array = array
        self.log = log


def dispose_helper(control):
    """The 0x5d35070 helper: dispose, weak decrement, maybe destroy."""
    _exact_obj(control, "control")
    control.dispose()
    old_weak = control.weak
    control.weak = (old_weak - 1) & MASK32
    if old_weak == 1:
        control.destroy()


def release_entry(control, single_threaded):
    """One entry of the release loop, exactly as written.

    single_threaded selects the plain decrement (nonzero) versus
    LOCK XADD (zero); the observable result is the same in this
    model, and both arms are tested.
    """
    _exact_obj(control, "control")
    if type(single_threaded) not in (bool, int):
        raise ValueError("single_threaded must be an exact bool or integer")
    if ((control.weak << 32) | control.use) == SENTINEL:
        control.use = 0
        control.weak = 0
        control.dispose()
        control.destroy()
        return
    old_use = control.use
    control.use = (old_use - 1) & MASK32
    if old_use == 1:
        dispose_helper(control)


def release_table(table, single_threaded):
    """The release loop as written: last entry to first, nulls skipped."""
    _exact_obj(table, "table")
    if type(single_threaded) not in (bool, int):
        raise ValueError("single_threaded must be an exact bool or integer")
    _exact_tables()
    for _ptr, control in reversed(table.entries):
        if control is None:
            continue
        release_entry(control, single_threaded)


def free_size(header_count):
    """Sized delete[] bytes for a released table (header base)."""
    _exact_int(header_count, "header_count", 1 << 512, -(1 << 512))
    if not isinstance(header_count, int) or isinstance(header_count, bool):
        raise ValueError("header_count is not a qword: %r"
                         % (header_count,))
    return (16 * (header_count & MASK64) + 8) & MASK64


def replace(obj, hw, single_threaded=False):
    """The window as written: zero, size, allocate, install, return.

    The release loop never runs here: the old array is loaded from
    the field zeroed at entry, so it is always null. The returned
    dict reports the dropped previous table (model-only
    observability for the leak) and whether anything was freed
    (never, from this window).
    """
    _exact_obj(obj, "obj")
    _exact_int(hw, "hw", 1 << 512, -(1 << 512))
    if type(single_threaded) not in (bool, int):
        raise ValueError("single_threaded must be an exact bool or integer")
    _exact_tables()
    dropped_old = obj.array
    obj.array = None  # entry zero-store (0x5f0b431)
    k, n = size_for_hw(hw)
    obj.log = k  # log field set before allocation
    allocation_bytes(n)  # raises on the overflow guard; obj left {None, k}
    new_table = Table(n, [(None, None)] * n)  # zeroed entries
    obj.array = new_table  # install (0x5f0b4b8)
    old = None  # load from the zeroed field (0x5f0b4b5): always null
    if old is None:
        return {"dropped_old": dropped_old, "freed": None, "released": False}
    raise AssertionError("unreachable: the zeroed field cannot hold a table")
