"""Python model of the RE-001 rebuild-and-replace routine 0x5d56120 (node #115).

Models only the established semantics from
research/work-items/RE-001-rebuild-replace-56120-115/:
destination pair rebuild, fresh 0x58-byte object construction, lazy
singleton link, install of the (view, owner) pair, and release of the
previous owner. Refcount increments follow the guard-byte rule only as
event counts (plain vs locked increment is not observable in the model).
The 0x6099ce0 subobject call is recorded as an event; its inner effect
is unknown and is not modelled.
"""

PACKED_SENTINEL = 0x100000001
DERIVED_TABLE = 0x64D08A8
MIDDLE_TABLE = 0x64CF200
OUTER_TABLE = 0x64C9830


class Ref:
    """A refcounted pointer target; owners counts owning references."""

    def __init__(self, name, owners=0):
        _exact_str(name, "name")
        _exact_int(owners, "owners", 1 << 512, -(1 << 512))
        if type(name) is not str:
            raise TypeError("name must be an exact str")
        if type(owners) is not int or owners < 0:
            raise ValueError("owners must be an exact non-negative int")
        self.name = name
        self.owners = owners
        self.destroyed = False

    def __repr__(self):
        return f"Ref({self.name!r}, owners={self.owners})"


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
    _exact_int(DERIVED_TABLE, "derived table", 1 << 512, -(1 << 512))
    _exact_int(MIDDLE_TABLE, "middle table", 1 << 512, -(1 << 512))
    _exact_int(OUTER_TABLE, "outer table", 1 << 512, -(1 << 512))
    _exact_int(PACKED_SENTINEL, "packed sentinel", 1 << 512, -(1 << 512))



def _exact_obj(value, label):
    if type(value) in (str, bytes, bytearray, int, float, bool, list,
                       tuple, dict, set, frozenset, type(None)):
        raise TypeError("%s must be an exact object" % label)
    return value


def _exact_list(value, label):
    if type(value) is not list:
        raise TypeError("%s must be an exact list" % label)
    return value


def _exact_tuple(value, label, length=None):
    if type(value) is not tuple:
        raise TypeError("%s must be an exact tuple" % label)
    if length is not None and len(value) != length:
        raise ValueError("%s must be an exact tuple" % label)
    return value


def _exact_bool(value, label):
    if type(value) is not bool:
        raise TypeError("%s must be an exact bool" % label)
    return value


def _exact_str(value, label):
    if type(value) is not str:
        raise TypeError("%s must be an exact text" % label)
    return value


def _exact_callable(value, label):
    if not callable(value):
        raise TypeError("%s must be callable" % label)
    return value

def _validate_ref(ref, allow_new_object=False):
    """Snapshot a ref's event name, refusing aliased refcount state.

    Returns the name release/incref will record, read before any mutation
    so a bad name/owners pair cannot leave a half-applied count change.
    """
    _exact_obj(ref, "ref")
    _exact_bool(allow_new_object, "allow_new_object")
    if type(ref) is Ref:
        if type(ref.name) is not str:
            raise TypeError("ref name must be an exact str")
        name = ref.name
    elif allow_new_object and type(ref) is NewObject:
        name = "installed-object"
    else:
        raise TypeError("ref must be an exact Ref")
    if type(ref.owners) is not int or ref.owners < 0:
        raise ValueError("owners must be an exact non-negative int")
    return name


def _validate_optional_ref(ref, allow_new_object=False):
    if ref is not None:
        _exact_obj(ref, "ref")
    _exact_bool(allow_new_object, "allow_new_object")
    return None if ref is None else _validate_ref(ref, allow_new_object)


def _validate_events(events):
    _exact_list(events, "events")
    if type(events) is not list:
        raise TypeError("events must be an exact list")


def _validate_pair(pair):
    _exact_tuple(pair, "pair", 2)
    if type(pair) is not tuple:
        raise TypeError("source pair must be an exact tuple")
    if len(pair) != 2:
        raise ValueError("source pair must have exactly two words")
    _validate_optional_ref(pair[1])
    return pair[0], pair[1]


def incref(ref, events):
    if ref is not None:
        _exact_obj(ref, "ref")
    _exact_list(events, "events")
    _validate_events(events)
    if ref is not None:
        name = _validate_ref(ref)
        ref.owners += 1
        events.append(("incref", name))


def release(ref, events):
    """Shared release helper 0x5d350c0, simplified: decrement, destroy at zero."""
    if ref is not None:
        _exact_obj(ref, "ref")
    _exact_list(events, "events")
    _validate_events(events)
    if ref is None:
        return
    name = _validate_ref(ref, allow_new_object=True)
    ref.owners -= 1
    events.append(("release", name))
    if ref.owners == 0:
        ref.destroyed = True
        events.append(("destroy", name))


class Dest:
    """Destination struct: pair A, pair B, view, owner."""

    def __init__(self, a0=None, a1=None, b0=None, b1=None, view=None, owner=None):
        if a0 is not None:
            if type(a0) is bool or type(a0) is float or (isinstance(a0, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(a0) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
                raise ValueError("a0 must be exact")
        if a1 is not None:
            if type(a1) is bool or type(a1) is float or (isinstance(a1, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(a1) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
                raise ValueError("a1 must be exact")
        if b0 is not None:
            if type(b0) is bool or type(b0) is float or (isinstance(b0, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(b0) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
                raise ValueError("b0 must be exact")
        if b1 is not None:
            if type(b1) is bool or type(b1) is float or (isinstance(b1, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(b1) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
                raise ValueError("b1 must be exact")
        if view is not None:
            if type(view) is bool or type(view) is float or (isinstance(view, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(view) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
                raise ValueError("view must be exact")
        if owner is not None:
            if type(owner) is bool or type(owner) is float or (isinstance(owner, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(owner) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
                raise ValueError("owner must be exact")
        _validate_optional_ref(a1)
        _validate_optional_ref(b1)
        _validate_optional_ref(owner, allow_new_object=True)
        self.a0, self.a1 = a0, a1
        self.b0, self.b1 = b0, b1
        self.view, self.owner = view, owner


class SubObject:
    def __init__(self):
        self.table = None
        self.a0 = self.a1 = None


class NewObject:
    def __init__(self):
        self.table = OUTER_TABLE
        self.packed = PACKED_SENTINEL
        self.sub = SubObject()
        self.b0 = self.b1 = None
        self.singleton_link = None
        self.owners = 1  # the destination +0x28 slot's single reference


class Singleton:
    """Lazy singleton accessor 0x5fe2680."""

    def __init__(self):
        self.guard = False
        self.cached = None
        self.builds = 0

    def _validate(self):
        if type(self) is not Singleton:
            raise TypeError("singleton must be an exact Singleton")
        if type(self.guard) is not bool:
            raise TypeError("guard must be an exact bool")
        if type(self.builds) is not int or self.builds < 0:
            raise ValueError("builds must be an exact non-negative int")
        if self.guard and (type(self.cached) is not dict
                           or "first_slot" not in self.cached):
            raise ValueError("guarded singleton must cache its record")

    def get(self, events):
        _exact_list(events, "events")
        _validate_events(events)
        self._validate()
        if self.guard:
            return self.cached
        self.builds += 1
        record_a = {"table": 0x64CED00, "packed": PACKED_SENTINEL,
                    "slot_10": 0x64CE930}
        record_b = {"first_slot": "record_a+0x10", "second": record_a}
        self.cached = record_b
        self.guard = True
        events.append(("singleton_build",))
        return self.cached


def init_subobject(sub, dest, events):
    """Initializer 0x5fe7210 (minus the unknown 0x6099ce0 inner effect)."""
    _exact_obj(sub, "sub")
    _exact_obj(dest, "dest")
    _exact_list(events, "events")
    _validate_events(events)
    if type(sub) is not SubObject:
        raise TypeError("sub must be an exact SubObject")
    if type(dest) is not Dest:
        raise TypeError("dest must be an exact Dest")
    a0, a1 = dest.a0, dest.a1
    _validate_optional_ref(a1)
    sub.table = MIDDLE_TABLE
    sub.a0, sub.a1 = a0, a1
    incref(sub.a1, events)
    events.append(("sub_init_string_call",))


def apply(dest, src_a, src_b, singleton, emit):
    """Routine 0x5d56120. src_a / src_b are (first_word, ref_or_None) pairs.

    emit is an event callback; the routine collects its events in order
    and emits them through it.
    """
    _exact_obj(dest, "dest")
    _exact_tuple(src_a, "src_a", 2)
    _exact_tuple(src_b, "src_b", 2)
    _exact_obj(singleton, "singleton")
    _exact_callable(emit, "emit")
    # Validate and snapshot every input before mutating dest or any
    # refcount: a malformed src_b, singleton, or emit must not leave
    # pair A installed/increfed (or the old owner released) behind.
    if type(dest) is not Dest:
        raise TypeError("dest must be an exact Dest")
    a0, a1 = _validate_pair(src_a)
    b0, b1 = _validate_pair(src_b)
    if type(singleton) is not Singleton:
        raise TypeError("singleton must be an exact Singleton")
    singleton._validate()
    if not callable(emit):
        raise TypeError("emit must be callable")
    old_owner = dest.owner
    _validate_optional_ref(old_owner, allow_new_object=True)
    events = []
    dest.a0, dest.a1 = a0, a1
    incref(a1, events)
    dest.b0, dest.b1 = b0, b1
    incref(b1, events)
    dest.view = None
    new = NewObject()
    init_subobject(new.sub, dest, events)
    new.sub.table = DERIVED_TABLE
    new.b0, new.b1 = b0, b1
    incref(b1, events)
    new.singleton_link = singleton.get(events)["first_slot"]
    dest.view = new.sub
    dest.owner = new
    if old_owner is not None:
        release(old_owner, events)
    else:
        events.append(("return_no_release",))
    for event in events:
        emit(event)
    return new


def _validate_cleanup(new, dest, events):
    _exact_obj(new, "new")
    _exact_obj(dest, "dest")
    _exact_list(events, "events")
    _validate_events(events)
    if type(new) is not NewObject:
        raise TypeError("new must be an exact NewObject")
    if type(new.sub) is not SubObject:
        raise TypeError("new.sub must be an exact SubObject")
    if type(dest) is not Dest:
        raise TypeError("dest must be an exact Dest")
    _validate_optional_ref(new.b1)
    _validate_optional_ref(new.sub.a1)
    _validate_optional_ref(dest.owner, allow_new_object=True)
    _validate_optional_ref(dest.b1)
    _validate_optional_ref(dest.a1)


def cleanup_full(new, dest, events):
    """Landing pad at 0x5d5624f + resume path."""
    _exact_obj(new, "new")
    _exact_obj(dest, "dest")
    _exact_list(events, "events")
    _validate_cleanup(new, dest, events)
    release(new.b1, events)
    new.sub.table = MIDDLE_TABLE
    release(new.sub.a1, events)
    events.append(("base_destroy_sub",))
    events.append(("delete_new", 0x58))
    cleanup_resume(dest, events)


def cleanup_delete(new, dest, events):
    """Landing pad at 0x5d56261 + resume path."""
    _exact_obj(new, "new")
    _exact_obj(dest, "dest")
    _exact_list(events, "events")
    _validate_cleanup(new, dest, events)
    events.append(("delete_new", 0x58))
    cleanup_resume(dest, events)


def cleanup_resume(dest, events):
    """Landing pad at 0x5d56258 + resume path at 0x5d562ad."""
    _exact_obj(dest, "dest")
    _exact_list(events, "events")
    _validate_events(events)
    if type(dest) is not Dest:
        raise TypeError("dest must be an exact Dest")
    _validate_optional_ref(dest.owner, allow_new_object=True)
    _validate_optional_ref(dest.b1)
    _validate_optional_ref(dest.a1)
    release(dest.owner, events)
    release(dest.b1, events)
    release(dest.a1, events)
    events.append(("unwind_resume",))
