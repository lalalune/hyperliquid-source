"""Model of node #115 routine 0x5d51010: tear down one composite
object in seven phases.

Pinned from the digest-verified node #115 binary
(SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).

The routine takes one argument, an object pointer in rdi, and
returns nothing. In instruction order:

1. Member: if the pointer at object +0x210 is non-null, call
   the destroy routine 0x5d8d820 with it, then operator delete
   it with size 0x290. The +0x210 slot itself is never
   written.
2. First array, backwards: the count at +0x68 is walked down
   to zero (the count slot is written back on every iteration
   and ends at 0). Each element is 0x30 bytes at the buffer
   pointed to by +0x1f0; each element holds one string with
   its pointer at +0x00, its size at +0x08 (never read), and
   its capacity-or-inline-buffer at +0x10. A pointer equal to
   the element's own +0x10 slot address is inline (SSO) and
   frees nothing; otherwise the pointer is deleted with size
   capacity + 1.
3. Second array, forwards: elements are 0x30 bytes from the
   begin pointer at +0x1f8 to the end pointer at +0x200,
   with the same string layout and the same SSO rule. After
   the walk, +0x200 is reset to +0x1f8.
4. Post-reset re-walk: the binary then re-walks from +0x1f8
   to +0x200, but +0x200 was just reset to +0x1f8 and +0x1f8
   is not written in between, so the walk's entry condition
   is already satisfied and it deletes nothing on any entry
   path. The re-walk instructions (including the delete at
   0x5d51108) are present in the range but execute zero
   iterations; the model records this as a vacuous step, not
   as a second deletion pass.
5. Second-array buffer: if the +0x1f8 buffer pointer is
   non-null, delete it with size +0x208 minus +0x1f8 (the
   capacity-end slot minus the begin slot, in bytes).
6. Head count: if the qword at +0x00 is non-zero, zero it.
   Nothing is freed here.
7. Pointer vector: if +0x58 differs from +0x50, reset +0x58
   to +0x50 first; then, if +0x50 is non-null, tail-jump to
   operator delete with size +0x60 minus +0x50. A null begin
   with a non-null end still resets the end and returns
   without deleting.

The routine never frees the object itself, never writes the
+0x210, +0x1f8, +0x208, +0x50 or +0x60 slots, and never
writes any element string slot. The destroy callee 0x5d8d820
is opaque here: only its argument and its position before
the member delete are pinned.
"""

DESTROY_CALLEE = 0x5D8D820
MEMBER_DELETE_SIZE = 0x290
ELEMENT_STRIDE = 0x30
DELETE_CALLEE = 0x63F0D80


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
    _exact_int(DELETE_CALLEE, "delete callee", 1 << 512, -(1 << 512))
    _exact_int(DESTROY_CALLEE, "destroy callee", 1 << 512, -(1 << 512))
    _exact_int(ELEMENT_STRIDE, "element stride", 1 << 512, -(1 << 512))
    _exact_int(MASK64, "mask64", 1 << 512, -(1 << 512))
    _exact_int(MEMBER_DELETE_SIZE, "member delete size", 1 << 512, -(1 << 512))

def _qword(name, value):
    """Read a field at native qword width (exact integers only).

    An int subclass is refused, not merely a bool: its
    arithmetic can lie (an ``__and__`` returning 0 would mask
    every capacity and size to zero), so only the exact int
    shape the binary's qword slots can hold is read."""
    _exact_str(name, "name")
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    if type(value) is not int:
        raise ValueError("%s is not a qword: %r" % (name, value))
    return value & MASK64


def _identity(name, value):
    """Read an opaque pointer identity: None (null) or an
    exact non-empty str. Anything else (42, True, "", a str
    subclass with lying equality) cannot be a slot value."""
    _exact_str(name, "name")
    if value is not None:
        _exact_str(value, "value")
    if value is None:
        return None
    if type(value) is not str or not value:
        raise ValueError("%s is not a pointer identity: %r"
                         % (name, value))
    return value


def _string_plan(name, value):
    """Snapshot one array slot into delete sizes (None = inline).

    The slot must be an exact list/tuple of exact StringField;
    a dict/str/set/generator would alias keys, characters or
    iteration instead of elements. Each element's inline flag
    must be an exact bool. A heap element's pointer identity
    and capacity are read; an inline element's pointer and
    capacity slots are never read by the binary and stay
    unread here."""
    _exact_str(name, "name")
    if type(value) not in (list, tuple):
        raise ValueError("value must be an exact list or tuple")
    if type(value) is not list and type(value) is not tuple:
        raise ValueError("%s is not an element array: %r"
                         % (name, value))
    plan = []
    for field in tuple(value):
        if type(field) is not StringField:
            raise ValueError("%s element is not a StringField: %r"
                             % (name, field))
        inline = field.inline
        if type(inline) is not bool:
            raise ValueError("%s inline flag is not a bool: %r"
                             % (name, inline))
        if inline:
            plan.append(None)
        else:
            plan.append((_identity(name + " pointer", field.pointer),
                         (_qword(name + " capacity", field.capacity)
                          + 1) & MASK64))
    return plan


class StringField:
    """One 32-byte string field: pointer, capacity, inline flag.

    ``inline`` means the pointer equals the field's own +0x10
    slot address, so the binary frees nothing for it. For a
    heap string, ``pointer`` is an opaque identity and
    ``capacity`` is the value at +0x10; the delete size is
    capacity + 1. The size at +0x08 is never read by the
    binary and is not modelled."""

    def __init__(self, pointer, capacity, inline=False):
        self.pointer = pointer
        self.capacity = capacity
        self.inline = inline


class CompositeObject:
    """The object torn down by 0x5d51010, as plain fields."""

    def __init__(self, member=None, first=None, second=None,
                 second_buffer_size=None, head_count=0,
                 ptr_begin=None, ptr_end=None, ptr_cap_size=None):
        if first is not None:
            if type(first) not in (list, tuple):
                raise ValueError("first must be an exact list or tuple")
        if second is not None:
            if type(second) not in (list, tuple):
                raise ValueError("second must be an exact list or tuple")
        self.member = member
        # Snapshot exact arrays only: list() on a dict/str/set
        # would alias keys/characters/members as elements.
        # Element and scalar shapes are validated at teardown
        # time, so a refused object can be corrected and retried.
        for name, array in (("first", first), ("second", second)):
            if (array is not None and type(array) is not list
                    and type(array) is not tuple):
                raise ValueError("%s is not an element array: %r"
                                 % (name, array))
        self.first = list(first) if first is not None else []
        self.first_count = len(self.first)
        self.second = list(second) if second is not None else []
        # second_buffer_size is +0x208 minus +0x1f8 in bytes;
        # None stands for a null +0x1f8 buffer pointer.
        self.second_buffer_size = second_buffer_size
        self.second_end_reset = False
        self.head_count = head_count
        # ptr_begin/ptr_end are opaque buffer identities (None
        # for a null pointer); ptr_cap_size is +0x60 minus
        # +0x50 in bytes, used only when ptr_begin is not None.
        self.ptr_begin = ptr_begin
        self.ptr_end = ptr_end
        self.ptr_cap_size = ptr_cap_size


def teardown_composite(obj):
    """Run the seven phases on obj and return the event list.

    Events are ("destroy", member), ("delete", identity, size),
    ("tail_delete", identity, size), ("zero", field),
    ("reset", field) and ("rewalk_vacuous",) tuples, in binary
    order. A null object
    raises, matching the binary reading +0x210 immediately
    with no null check; a nonzero first count with no first
    buffer, or a second buffer size without a second buffer,
    likewise raises instead of inventing a layout."""
    _exact_obj(obj, "obj")
    _exact_tables()
    if type(obj) is not CompositeObject:
        raise ValueError("null object" if obj is None
                         else "not a CompositeObject: %r" % (obj,))
    # Read every slot exactly once and validate everything
    # that can refuse before the first event or mutation, so
    # a shape-blind post-construction assignment (or a lying
    # subclass value) cannot half-tear-down the object.
    # Inline pointer/capacity slots and the null-begin
    # ptr_cap_size stay unread, as in the binary.
    member = _identity("member", obj.member)
    first_plan = _string_plan("first", obj.first)
    first_count = _qword("first_count", obj.first_count)
    if first_count != len(first_plan):
        raise ValueError("first count does not match first array")
    second_plan = _string_plan("second", obj.second)
    second_buffer_size = obj.second_buffer_size
    if second_buffer_size is not None:
        second_buffer_size = _qword("second_buffer_size",
                                    second_buffer_size)
    head_count = _qword("head_count", obj.head_count)
    ptr_begin = _identity("ptr_begin", obj.ptr_begin)
    ptr_end = _identity("ptr_end", obj.ptr_end)
    ptr_cap_size = (_qword("ptr_cap_size", obj.ptr_cap_size)
                    if ptr_begin is not None else None)
    events = []
    # Phase 1: member.
    if member is not None:
        events.append(("destroy", member))
        events.append(("delete", member, MEMBER_DELETE_SIZE))
    # Phase 2: first array, backwards, count written to zero.
    for entry in reversed(first_plan):
        if entry is not None:
            events.append(("delete", entry[0], entry[1]))
    if first_count:
        obj.first_count = 0
    # Phase 3: second array, forwards, then reset end to begin.
    for entry in second_plan:
        if entry is not None:
            events.append(("delete", entry[0], entry[1]))
    obj.second_end_reset = True
    # Phase 4: post-reset re-walk, vacuous by construction.
    events.append(("rewalk_vacuous",))
    # Phase 5: second-array buffer.
    if second_buffer_size is not None:
        events.append(("delete", "second_buffer", second_buffer_size))
    # Phase 6: head count.
    if head_count != 0:
        obj.head_count = 0
        events.append(("zero", "head_count"))
    # Phase 7: pointer vector; end reset precedes the null check.
    if ptr_end != ptr_begin:
        obj.ptr_end = ptr_begin
        events.append(("reset", "ptr_end"))
    if ptr_begin is not None:
        events.append(("tail_delete", ptr_begin, ptr_cap_size))
    return events
