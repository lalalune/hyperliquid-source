"""Model of node #115 routine 0x5d50de0: a four-phase composite
destructor.

The routine takes one argument, the object pointer in rdi, and
destroys its contents in four phases, in order. It never frees the
object itself and never frees any chunk buffer; it only destroys
contents and resets the container state it owns.

Object fields the routine reads (all qwords):

  +0x00  first-chunk element count of the pointer vector (phase 4
         bound addend; zeroed at the end)
  +0x48  first-chunk buffer pointer of the pointer vector
  +0x50  second-chunk begin pointer of the pointer vector
  +0x58  second-chunk end pointer of the pointer vector
         (reset to the +0x50 begin pointer at the end)
  +0x68  first-chunk element count of the 0x30-byte element vector
         (phase 1 bound addend; drained to zero by phase 2)
  +0x1f0 first-chunk buffer pointer of the element vector
  +0x1f8 second-chunk begin pointer of the element vector
  +0x200 second-chunk end pointer of the element vector
         (reset to the +0x1f8 begin pointer at the end)

The four phases:

  1. Virtual-call walk over the element vector. The iteration
     count is (second-chunk byte size / 0x30) + the +0x68 count.
     Element i comes from the first chunk when i <= 7 and from
     the second chunk at index i - 8 otherwise. Each element is
     0x30 bytes: a string at +0x00 (pointer +0x00, size +0x08
     never read, capacity-or-inline-buffer +0x10), 8 unread
     bytes at +0x20, and a pointer at +0x28 to a struct whose
     +0x140/+0x148 delimit a 0x10-stride list. For each list
     entry, in order, the entry's first qword is its object
     pointer; the function pointer at vtable slot +0x100 is
     loaded, and when it differs from the sentinel 0x5d48450 it
     is called with (entry object, element address). Sentinel
     entries are skipped, not called.
  2. First-chunk string disposal, backwards. The +0x68 count is
     decremented to zero, one element at a time from the last to
     the first; each element's string is freed with operator
     delete (entry 0x63f0d80) with size capacity + 1 when its
     pointer differs from its own +0x10 slot address (heap
     string); a pointer equal to that slot address is an inline
     (SSO) string and nothing is freed.
  3. Second-chunk string disposal, forwards. Each second-chunk
     element's string is freed the same way (heap only, size
     capacity + 1), in order; then the +0x200 end pointer is
     reset to the +0x1f8 begin pointer.
  4. Pointer-vector teardown. The iteration count is
     (second-chunk byte size / 8) + the qword at +0x00. Pointer
     i comes from the first chunk when i <= 7 and from the
     second chunk at index i - 8 otherwise. Each non-null
     pointer is destroyed by the callee at 0x5d8d820 and then
     freed with operator delete with size 0x290. Finally the
     +0x00 qword is zeroed (when non-zero) and the +0x58 end
     pointer is reset to the +0x50 begin pointer (when they
     differ).

The callees' internals are not modelled: the binary pins only
that they are invoked, with these arguments, in this order.
The model is event-based: elements and pointers are tokens
(strings), and destroy_composite returns the ordered event list
plus the resulting container state. The object fields the
routine resets are reported as reset events, not silently
applied to the inputs.
"""

SENTINEL_SLOT = 0x5D48450
DELETE_ENTRY = 0x63F0D80
DESTROY_CALLEE = 0x5D8D820
POINTER_DELETE_SIZE = 0x290
ELEMENT_SIZE = 0x30
FIRST_CHUNK_SLOTS = 8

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
    _exact_int(DELETE_ENTRY, "delete entry", 1 << 512, -(1 << 512))
    _exact_int(DESTROY_CALLEE, "destroy callee", 1 << 512, -(1 << 512))
    _exact_int(ELEMENT_SIZE, "element size", 1 << 512, -(1 << 512))
    _exact_int(FIRST_CHUNK_SLOTS, "first chunk slots", 1 << 512, -(1 << 512))
    _exact_int(MASK64, "mask64", 1 << 512, -(1 << 512))
    _exact_int(POINTER_DELETE_SIZE, "pointer delete size", 1 << 512, -(1 << 512))
    _exact_int(SENTINEL_SLOT, "sentinel slot", 1 << 512, -(1 << 512))

def _qword(name, value):
    """Read a field at native qword width (exact integers only)."""
    _exact_str(name, "name")
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    if type(value) is not int:
        raise ValueError("%s is not a qword: %r" % (name, value))
    return value & MASK64


def _exact_name(name, label):
    _exact_str(name, "name")
    _exact_str(label, "label")
    if type(name) is not str or not name:
        raise DestructorError("%s name must be a non-empty string" % label)
    return name


def _snapshot_chunk(value, label):
    """Snapshot an exact list/tuple chunk; aliases are not chunks.

    A dict would alias to its keys, a generator would be consumed
    (and, for entries, silently dropped by a second list() call),
    and a set has no chunk order, so none of them is accepted.
    """
    if type(value) not in (list, tuple):
        raise ValueError("value must be an exact list or tuple")
    _exact_str(label, "label")
    if type(value) is not list and type(value) is not tuple:
        raise DestructorError("%s must be an exact list or tuple" % label)
    return list(value)


class DestructorError(ValueError):
    """Raised for inputs the binary could not walk as given."""


def _check_string(string, label):
    """Validate one (kind, pointer, capacity) string triple."""
    _exact_tuple(string, "string")
    _exact_str(label, "label")
    if type(string) is not tuple or len(string) != 3:
        raise DestructorError("%s must be a (kind, pointer, capacity) triple"
                              % label)
    kind, pointer, capacity = string
    if type(kind) is not str or kind not in ("heap", "inline"):
        raise DestructorError("%s kind must be 'heap' or 'inline'" % label)
    if type(pointer) is not str or not pointer:
        raise DestructorError("%s pointer token must be a non-empty string"
                              % label)
    if kind == "heap":
        if type(capacity) is not int:
            raise DestructorError(
                "%s heap capacity must be an exact integer" % label)
    elif capacity is not None:
        raise DestructorError("%s inline string carries no capacity" % label)


def _check_entries(entries, label):
    """Validate one element's 0x10-stride entry list; return a snapshot."""
    if type(entries) not in (list, tuple):
        raise ValueError("entries must be an exact list or tuple")
    _exact_str(label, "label")
    if type(entries) is not list and type(entries) is not tuple:
        raise DestructorError("%s entries must be an exact list or tuple"
                              % label)
    snapshot = []
    for entry in entries:
        if type(entry) is not tuple or len(entry) != 2:
            raise DestructorError("%s entry must be (object, slot)" % label)
        obj, slot = entry
        if type(obj) is not str or not obj:
            raise DestructorError("%s object token must be a string" % label)
        if type(slot) is not int:
            raise DestructorError("%s slot must be an exact integer" % label)
        snapshot.append((obj, slot))
    return snapshot


class Element:
    """One 0x30-byte element: a string plus a 0x10-stride list."""

    def __init__(self, name, string, entries=()):
        _exact_str(name, "name")
        _exact_tuple(string, "string")
        if type(entries) not in (list, tuple):
            raise ValueError("entries must be an exact list or tuple")
        _exact_name(name, "element")
        _check_string(string, name)
        self.name = name
        self.string = string
        self.entries = _check_entries(entries, name)


class CompositeObject:
    """The object as routine 0x5d50de0 sees it.

    ``elem_first`` / ``elem_second`` are the element vector's
    first- and second-chunk element lists; ``elem_first_count``
    is the +0x68 count (phase 1 bound addend, drained by
    phase 2). ``ptr_first`` / ``ptr_second`` are the pointer
    vector's chunk lists of tokens (or None for null slots);
    ``ptr_first_count`` is the +0x00 qword (phase 4 bound
    addend, zeroed at the end).
    """

    def __init__(self, name, elem_first=(), elem_second=(),
                 elem_first_count=None, ptr_first=(), ptr_second=(),
                 ptr_first_count=None):
        _exact_str(name, "name")
        if type(elem_first) not in (list, tuple):
            raise ValueError("elem_first must be an exact list or tuple")
        if type(elem_second) not in (list, tuple):
            raise ValueError("elem_second must be an exact list or tuple")
        if elem_first_count is not None:
            _exact_int(elem_first_count, "elem_first_count", 1 << 512, -(1 << 512))
        if type(ptr_first) not in (list, tuple):
            raise ValueError("ptr_first must be an exact list or tuple")
        if type(ptr_second) not in (list, tuple):
            raise ValueError("ptr_second must be an exact list or tuple")
        if ptr_first_count is not None:
            _exact_int(ptr_first_count, "ptr_first_count", 1 << 512, -(1 << 512))
        self.name = _exact_name(name, "object")
        self.elem_first = _snapshot_chunk(elem_first, "elem_first")
        self.elem_second = _snapshot_chunk(elem_second, "elem_second")
        self.ptr_first = _snapshot_chunk(ptr_first, "ptr_first")
        self.ptr_second = _snapshot_chunk(ptr_second, "ptr_second")
        if elem_first_count is None:
            elem_first_count = len(self.elem_first)
        if ptr_first_count is None:
            ptr_first_count = len(self.ptr_first)
        for value, label in ((elem_first_count, "elem_first_count"),
                             (ptr_first_count, "ptr_first_count")):
            if type(value) is not int:
                raise DestructorError(
                    "%s must be an exact integer" % label)
        self.elem_first_count = elem_first_count
        self.ptr_first_count = ptr_first_count
        for token in self.ptr_first + self.ptr_second:
            if token is not None and (type(token) is not str
                                      or not token):
                raise DestructorError(
                    "pointer token must be a string or None")
        for element in self.elem_first + self.elem_second:
            if type(element) is not Element:
                raise DestructorError("element vector holds Elements")

def _plan_walk(first, second, first_count, label):
    """Plan the walked items in the binary's literal order.

    Item i comes from ``first`` when i <= 7, else from ``second``
    at index i - 8; the walk length is len(second) + first_count.
    Inputs that would read past a provided chunk raise, since
    the binary would read out of bounds there. Bounds are checked
    arithmetically before any item is read, so a huge masked
    count fails fast instead of looping.
    """
    if type(first) not in (list, tuple):
        raise ValueError("first must be an exact list or tuple")
    if type(second) not in (list, tuple):
        raise ValueError("second must be an exact list or tuple")
    _exact_int(first_count, "first_count", 1 << 512, -(1 << 512))
    _exact_str(label, "label")
    total = (len(second) + first_count) & MASK64
    if total and min(total, FIRST_CHUNK_SLOTS) > len(first):
        raise DestructorError(
            "%s walk past first chunk" % label)
    if total > FIRST_CHUNK_SLOTS and total - FIRST_CHUNK_SLOTS > len(second):
        raise DestructorError(
            "%s walk past second chunk" % label)
    return tuple(first[i] if i <= 7 else second[i - FIRST_CHUNK_SLOTS]
                 for i in range(total))


def destroy_composite(obj):
    """Return the ordered event list for ``obj``'s destruction.

    Events: ("virtual_call", element name, object token) for
    each non-sentinel list entry; ("delete_string", pointer,
    capacity + 1) for each heap string; ("destroy", pointer)
    and ("delete_pointer", pointer, 0x290) per non-null pointer;
    ("reset_elem_count", 0), ("reset_elem_end",),
    ("clear_ptr_count", 0) and ("reset_ptr_end",) for the
    container-state resets. The inputs are left unchanged.

    Every field is read once into a snapshot and every shape the
    walk will read is validated before the first event is
    emitted, so a malformed later phase cannot leave earlier
    phases half-reported. Slots the walk never reads are not
    validated here (the constructors already checked them).
    """
    _exact_obj(obj, "obj")
    _exact_tables()
    if type(obj) is not CompositeObject:
        raise TypeError("destroy_composite takes a CompositeObject")
    _exact_name(obj.name, "object")
    elem_first, elem_second = obj.elem_first, obj.elem_second
    ptr_first, ptr_second = obj.ptr_first, obj.ptr_second
    for chunk, label in ((elem_first, "elem_first"),
                         (elem_second, "elem_second"),
                         (ptr_first, "ptr_first"),
                         (ptr_second, "ptr_second")):
        if type(chunk) is not list:
            raise DestructorError("%s must be an exact list" % label)
    elem_first_count = _qword("elem_first_count", obj.elem_first_count)
    ptr_first_count = _qword("ptr_first_count", obj.ptr_first_count)
    elem_walk = _plan_walk(elem_first, elem_second,
                           elem_first_count, "element vector")
    ptr_walk = _plan_walk(ptr_first, ptr_second,
                          ptr_first_count, "pointer vector")
    if elem_first_count > len(elem_first):
        raise DestructorError(
            "phase 2 count past first chunk")
    # Validate exactly what each phase reads, before any event.
    calls = []
    for element in elem_walk:
        if type(element) is not Element:
            raise DestructorError("element vector holds Elements")
        name = _exact_name(element.name, "element")
        for entry_obj, slot in _check_entries(element.entries, name):
            if _qword("slot", slot) != SENTINEL_SLOT:
                calls.append(("virtual_call", name, entry_obj))
    phase2 = []
    for index in range(elem_first_count - 1, -1, -1):
        element = elem_first[index]
        if type(element) is not Element:
            raise DestructorError("element vector holds Elements")
        name = _exact_name(element.name, "element")
        string = element.string
        _check_string(string, name)
        kind, pointer, capacity = string
        if kind == "heap":
            phase2.append(("delete_string", pointer,
                           (_qword("capacity", capacity) + 1) & MASK64))
    phase3 = []
    for element in elem_second:
        if type(element) is not Element:
            raise DestructorError("element vector holds Elements")
        name = _exact_name(element.name, "element")
        string = element.string
        _check_string(string, name)
        kind, pointer, capacity = string
        if kind == "heap":
            phase3.append(("delete_string", pointer,
                           (_qword("capacity", capacity) + 1) & MASK64))
    phase4 = []
    for pointer in ptr_walk:
        if pointer is not None and (type(pointer) is not str
                                    or not pointer):
            raise DestructorError(
                "pointer token must be a string or None")
        if pointer is not None:
            phase4.append(("destroy", pointer))
            phase4.append(("delete_pointer", pointer,
                           POINTER_DELETE_SIZE))
    return (calls + phase2 + [("reset_elem_count", 0)]
            + phase3 + [("reset_elem_end",)]
            + phase4 + [("clear_ptr_count", 0), ("reset_ptr_end",)])
