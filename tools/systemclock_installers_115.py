"""Python model of node #115's SystemClockWrapper vtable installers
(RE-001).

Faithful model of the 22 windows in
research/work-items/RE-001-systemclock-installers-115/:
the five installer routines (wrapper ctor C1 0x5fd0090, Emulated D2
0x6029110, wrapper D2 0x6029230, wrapper D0 0x6029500, Emulated D0
0x6029620), the shared record-append 0x6099ce0 and grow 0x6099790
helpers, the shared_ptr last-use helper 0x5d35070, the Emulated
ctor C1 0x6029390 with its landing pad 0x602934c, the three entry
thunks (0x5fcc5d0, 0x5fcc600, 0x5fcc630) and their manager op
dispatch, the three registrations (0x5fd27c0, 0x5fd20d0, 0x5fd24c0)
with the registry node D2 0x5fcc700, the three invokers
(0x5fcd550, 0x5fcd5b0, 0x5fcf450), the make_shared factory
0x60297a0 and the holder accessor 0x5fcf430.

The five installers and the three thunks are re-shipped
byte-identical from the RE-001-canonical-lea-sites-115 packet
(open PR #3352, now merged); the model builds on the same
shared_ptr and slot-24 semantics that packet pinned.

Bound to node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
"""

# --- constants pinned by the binary -----------------------------------

WRAPPER_VTABLE = 0x64CDD88
BASE_VTABLE = 0x64D3420 + 0x10
EMULATED_VTABLE = 0x64D1650
NODE_VTABLE = 0x64CDE68
ENTRY_VTABLE = 0x64D8ED0
FACTORY_CB_VTABLE = 0x64D1C38

# The three FactoryEntry vtable headers (RELATIVE records).
FACTORY_ENTRY_HEADERS = (0x64CD9C0, 0x64CD9C8, 0x64CD9D8, 0x64CD9E8, 0x64CD9F8)
# The three entry thunks and the vtable each one is installed with.
THUNKS = {0x5FCC5D0: 0x64CD9D0, 0x5FCC600: 0x64CD9E0, 0x5FCC630: 0x64CD9F0}
# The three invokers (name -> (invoker addr, thunk addr, mode)).
INVOKERS = {
    "MockEnv": (0x5FCD5B0, 0x5FCC5D0, None),
    "CompositeEnv": (0x5FCF450, 0x5FCC600, None),
    "TimeEmulatedSystemClock": (0x5FCD550, 0x5FCC630, 0),
}
# The wrapper is 0x30 bytes; the emulated clock is 0x50 bytes.
WRAPPER_SIZE = 0x30
EMULATED_SIZE = 0x50
# The record-append vector element is 0x30 bytes.
RECORD_SIZE = 0x30
# The factory allocates 0x60 bytes for the make_shared object.
FACTORY_ALLOC = 0x60
# The make_shared control block starts at counts 0x100000001.
FACTORY_COUNTS = 0x100000001

# The scaled-add constant from the emulated slot-24 (0x6025eb0),
# re-implemented here exactly as in tools/canonical_lea_sites_115.py.
SCALE = 0x431BDE82D7B634DB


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
    _exact_int(BASE_VTABLE, "base vtable", 1 << 512, -(1 << 512))
    _exact_int(EMULATED_SIZE, "emulated size", 1 << 512, -(1 << 512))
    _exact_int(EMULATED_VTABLE, "emulated vtable", 1 << 512, -(1 << 512))
    _exact_int(ENTRY_VTABLE, "entry vtable", 1 << 512, -(1 << 512))
    _exact_int(FACTORY_ALLOC, "factory alloc", 1 << 512, -(1 << 512))
    _exact_int(FACTORY_CB_VTABLE, "factory cb vtable", 1 << 512, -(1 << 512))
    _exact_int(FACTORY_COUNTS, "factory counts", 1 << 512, -(1 << 512))
    _exact_tuple(FACTORY_ENTRY_HEADERS, "factory entry headers")
    _exact_pinned(FACTORY_ENTRY_HEADERS, "factory entry headers")
    _exact_dict(INVOKERS, "invokers")
    _exact_pinned(INVOKERS, "invokers")
    _exact_int(NODE_VTABLE, "node vtable", 1 << 512, -(1 << 512))
    _exact_int(RECORD_SIZE, "record size", 1 << 512, -(1 << 512))
    _exact_int(SCALE, "scale", 1 << 512, -(1 << 512))
    _exact_dict(THUNKS, "thunks")
    _exact_pinned(THUNKS, "thunks")
    _exact_int(WRAPPER_SIZE, "wrapper size", 1 << 512, -(1 << 512))
    _exact_int(WRAPPER_VTABLE, "wrapper vtable", 1 << 512, -(1 << 512))

def scaled_add(v40):
    """Mirror the imul/sar sequence at 0x6025f92..0x6025fae."""
    _exact_int(v40, "v40", 1 << 512, -(1 << 512))
    product = SCALE * v40  # signed 128-bit product
    high = product >> 64  # arithmetic shift, floor for negatives
    return (high >> 18) + (1 if v40 < 0 else 0)


# --- shared_ptr ---------------------------------------------------------

class ControlBlock:
    """A shared_ptr control block: (use_count, weak_count) plus the
    dispose/destroy slots. The binary keeps the counts in one 64-bit
    word: low 32 bits use, high 32 bits weak (0x100000001 = (1, 1))."""

    def __init__(self, use=1, weak=1, atomic=False):
        _exact_int(use, "use", 1 << 512, -(1 << 512))
        _exact_int(weak, "weak", 1 << 512, -(1 << 512))
        _exact_bool(atomic, "atomic")
        self.use = use
        self.weak = weak
        self.atomic = atomic  # the byte at 0x64ed290 selects lock xadd
        self.disposed = False
        self.destroyed = False
        self.dispose_calls = 0
        self.destroy_calls = 0

    def dispose(self):
        """Control-block slot 0x10: destroy the managed object."""
        self.dispose_calls += 1
        self.disposed = True

    def destroy(self):
        """Control-block slot 0x18: destroy the control block."""
        self.destroy_calls += 1
        self.destroyed = True

    def __repr__(self):
        return "ControlBlock(use=%d, weak=%d)" % (self.use, self.weak)


class SharedPtr:
    """A shared_ptr: (object, control block). Copying bumps the use
    count (0x64ed290 selector in the binary); releasing follows the
    last-use helper 0x5d35070."""

    def __init__(self, obj, control):
        if type(obj) is bool or type(obj) is float or (isinstance(obj, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(obj) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("obj must be exact")
        if type(control) is bool or type(control) is float or (isinstance(control, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(control) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("control must be exact")
        self.obj = obj
        self.control = control

    def copy(self):
        """The wrapper ctor's copy at 0x5fd00f4..0x5fd0104: bump the
        use count and share the control block."""
        if self.control is not None:
            self.control.use += 1
        return SharedPtr(self.obj, self.control)

    def release(self):
        """The last-use helper 0x5d35070: when the use count reaches
        0, dispose the object (slot 0x10); then decrement the weak
        count, and when the old weak count was 1, destroy the
        control block (slot 0x18). Returns the events, in order."""
        events = []
        ctrl = self.control
        if ctrl is None:
            return events
        ctrl.use -= 1
        if ctrl.use == 0:
            ctrl.dispose()
            events.append("dispose")
            old_weak = ctrl.weak
            ctrl.weak -= 1
            events.append("weak--")
            if old_weak == 1:
                ctrl.destroy()
                events.append("destroy")
        self.obj = None
        self.control = None
        return events


def last_use_helper(control):
    """The 0x5d35070 helper on a bare control block: dispose when
    the use count hits 0, weak-decrement, destroy at old weak 1.
    Mirrors SharedPtr.release without the pointer bookkeeping."""
    if type(control) is bool or type(control) is float or (isinstance(control, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(control) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("control must be exact")
    events = []
    control.use -= 1
    if control.use == 0:
        control.dispose()
        events.append("dispose")
        old_weak = control.weak
        control.weak -= 1
        events.append("weak--")
        if old_weak == 1:
            control.destroy()
            events.append("destroy")
    return events


# --- options vector ------------------------------------------------------

class OptionsVector:
    """The vector at owner+0x08..+0x18: a list of 0x30-byte records
    {std::string name, qword ptr1, qword ptr2}. The append helper
    0x6099ce0 copies short strings inline (SSO, len<=15) and
    allocates for longer ones; at capacity it grows via 0x6099790."""

    SSO_LIMIT = 15
    MAX_CAPACITY = 0x2AAAAAAAAAAAAAA

    def __init__(self):
        self.records = []
        self.capacity = 0
        self.buffer_freed = False

    def append(self, name, ptr1, ptr2):
        """0x6099ce0: grow when full, then copy the record. The
        string is stored inline when len<=15, heap-allocated
        otherwise (the model keeps the heap flag)."""
        _exact_str(name, "name")
        if type(ptr1) is bool or type(ptr1) is float or (isinstance(ptr1, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(ptr1) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("ptr1 must be exact")
        if type(ptr2) is bool or type(ptr2) is float or (isinstance(ptr2, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(ptr2) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("ptr2 must be exact")
        if len(self.records) == self.capacity:
            self.grow()
        heap = len(name) > self.SSO_LIMIT
        self.records.append({"name": name, "ptr1": ptr1, "ptr2": ptr2,
                             "heap": heap})
        return self.records[-1]

    def grow(self):
        """0x6099790: double the capacity (0xaaaaaaaaaaaaaaab
        divide-by-48), bounded by the max check; move-construct the
        records (SSO strings copied inline, heap strings moved with
        the source nulled) and free the old buffer."""
        if self.capacity == 0:
            new_capacity = 1
        else:
            new_capacity = self.capacity * 2
        if new_capacity > self.MAX_CAPACITY:
            raise OverflowError("options-vector capacity overflow")
        moved = []
        for record in self.records:
            if record["heap"]:
                moved.append(dict(record))
                record["name"] = None  # the source string is nulled
            else:
                moved.append(dict(record))
        self.records = moved
        self.capacity = new_capacity
        self.buffer_freed = True
        return new_capacity

    def destroy(self):
        """The D2 vector teardown: string-dispose each record, then
        free the buffer."""
        disposed = len(self.records)
        self.records = []
        self.capacity = 0
        self.buffer_freed = True
        return disposed


# --- clocks --------------------------------------------------------------

class Wrapper:
    """The SystemClockWrapper object (0x30 bytes): +0x00 vtable,
    +0x08..+0x18 the options vector, +0x20/+0x28 the wrapped-clock
    shared_ptr. The ctor C1 0x5fd0090 installs the vtable, zeroes
    the vector range, copies the shared_ptr and appends the record
    {"", this+0x20, 0x6504b80}."""

    def __init__(self, wrapped=None):
        if type(wrapped) is bool or type(wrapped) is float or (isinstance(wrapped, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(wrapped) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("wrapped must be exact")
        self.vtable = WRAPPER_VTABLE
        self.options = OptionsVector()
        self.wrapped = wrapped  # a SharedPtr, or None
        self.deleted = False
        self.size = WRAPPER_SIZE

    @classmethod
    def ctor_c1(cls, wrapped):
        """0x5fd0090: the wrapper ctor. `wrapped` is the caller's
        SharedPtr; the copy bumps the use count."""
        if type(cls) is bool or type(cls) is float or (isinstance(cls, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(cls) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("cls must be exact")
        if type(wrapped) is bool or type(wrapped) is float or (isinstance(wrapped, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(wrapped) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("wrapped must be exact")
        obj = cls.__new__(cls)
        obj.vtable = WRAPPER_VTABLE
        obj.options = OptionsVector()
        obj.wrapped = wrapped.copy() if wrapped is not None else None
        obj.deleted = False
        obj.size = WRAPPER_SIZE
        obj.options.append("", "this+0x20", 0x6504B80)
        return obj

    def dtor_d2(self):
        """0x6029230: the wrapper D2. Releases the wrapped clock,
        installs the base vtable and destroys the options vector."""
        events = []
        if self.wrapped is not None:
            events.extend(self.wrapped.release())
            self.wrapped = None
        self.vtable = BASE_VTABLE
        events.append("vector-destroy:%d" % self.options.destroy())
        return events

    def dtor_d0(self):
        """0x6029500: the wrapper D0. The D2 body plus operator
        delete 0x30. The binary never references it: no direct
        caller, no qword hits, no RELATIVE slot."""
        events = self.dtor_d2()
        self.deleted = True
        events.append("delete:0x30")
        return events


class EmulatedClock(Wrapper):
    """The EmulatedSystemClock (0x50 bytes): a wrapper plus the
    emulated state at +0x30 (seeded time), +0x38/+0x40 (zeroed),
    +0x48/+0x49 (the mode byte, duplicated). The ctor C1 0x6029390
    calls the wrapper ctor, installs the emulated vtable, reads the
    wrapped clock's slot-24 GetCurrentTime to seed +0x30, and
    appends two records."""

    def __init__(self, wrapped=None, mode=0, seed=0):
        if type(wrapped) is bool or type(wrapped) is float or (isinstance(wrapped, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(wrapped) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("wrapped must be exact")
        _exact_int(mode, "mode", 1 << 512, -(1 << 512))
        _exact_int(seed, "seed", 1 << 512, -(1 << 512))
        super().__init__(wrapped)
        self.vtable = EMULATED_VTABLE
        self.size = EMULATED_SIZE
        self.seeded = seed  # +0x30
        self.offset40 = 0  # +0x40
        self.mode = mode  # +0x48 and +0x49
        self.mode_dup = mode

    @classmethod
    def ctor_c1(cls, wrapped, mode, get_current_time):
        """0x6029390: the emulated ctor. `get_current_time` is the
        wrapped clock's slot-24: it fills (out, value_out) and the
        ctor stores value_out at +0x30. The value_out slot is
        preloaded with the constant 0x4fb647d0, exactly as the
        binary does at 0x60293f3."""
        if type(cls) is bool or type(cls) is float or (isinstance(cls, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(cls) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("cls must be exact")
        if type(wrapped) is bool or type(wrapped) is float or (isinstance(wrapped, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(wrapped) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("wrapped must be exact")
        _exact_int(mode, "mode", 1 << 512, -(1 << 512))
        _exact_callable(get_current_time, "get_current_time")
        obj = cls.__new__(cls)
        obj.vtable = WRAPPER_VTABLE  # the wrapper ctor installs this
        obj.options = OptionsVector()
        obj.wrapped = wrapped.copy() if wrapped is not None else None
        obj.deleted = False
        obj.size = EMULATED_SIZE
        obj.options.append("", "this+0x20", 0x6504B80)
        obj.vtable = EMULATED_VTABLE  # then the emulated vtable
        _out, value_out = get_current_time(0x4FB647D0)
        obj.seeded = value_out  # +0x30
        obj.offset40 = 0  # +0x40, zeroed by the ctor
        obj.mode = mode
        obj.mode_dup = mode  # +0x48 and +0x49
        obj.options.append("", "this", 0x6505960)
        obj.options.append("", "this", 0x6505920)
        return obj

    def dtor_d2(self):
        """0x6029110: the Emulated D2. Same shape as the wrapper
        D2: release the wrapped clock, install the base vtable,
        destroy the options vector."""
        return super().dtor_d2()

    def dtor_d0(self):
        """0x6029620: the Emulated D0. The D2 body plus operator
        delete 0x50."""
        events = self.dtor_d2()
        self.deleted = True
        events.append("delete:0x50")
        return events

    def get_current_time(self, value_out):
        """The emulated slot-24 0x6025eb0, mirroring
        tools/canonical_lea_sites_115.py's emulated_slot24: flag
        +0x48 set returns *(node+0x30) plus the scaled add of
        *(node+0x40); flag clear recurses to the wrapped clock,
        merges the result, then runs the scaled add when the
        merged code is 0. Returns (code, value)."""
        _exact_int(value_out, "value_out", 1 << 512, -(1 << 512))
        if self.mode:
            return 0, self.seeded + scaled_add(self.offset40)
        if self.wrapped is None:
            return 0, value_out
        code, value = self.wrapped.obj.get_current_time(value_out)
        if code == 0:
            value += scaled_add(self.offset40)
        return code, value


# --- thunk manager ---------------------------------------------------------

class ThunkFunction:
    """A std::function built from a {manager, invoker} pair: 0x20
    bytes {storage 0x10, manager, invoker}. The storage starts
    zeroed; the manager thunk dispatches op on it."""

    def __init__(self, manager, invoker):
        _exact_int(manager, "manager", 1 << 512, -(1 << 512))
        _exact_int(invoker, "invoker", 1 << 512, -(1 << 512))
        self.storage = 0
        self.manager = manager  # a thunk address
        self.invoker = invoker

    def clone(self):
        """Manager op 2: copy the 8-byte functor storage. The
        caller copies the manager/invoker pair separately (as the
        binary does at 0x5fd21a4 and 0x5fd2526)."""
        copy = ThunkFunction(self.manager, self.invoker)
        copy.storage = self.storage
        return copy

    def destroy(self):
        """Manager op 3: destroy the functor. A no-op returning 0
        for a plain function pointer: there is nothing to free."""
        return 0


def manager_dispatch(thunk, dest, src, op):
    """The three entry thunks (0x5fcc5d0, 0x5fcc600, 0x5fcc630),
    one body each: op 0 installs the vtable at (%rdi), op 1 stores
    rsi at (%rdi), op 2 clones the storage, op 3 destroys it.
    Only ops 2 and 3 are ever invoked in the binary."""
    if type(thunk) is bool or type(thunk) is float or (isinstance(thunk, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(thunk) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("thunk must be exact")
    if type(dest) is bool or type(dest) is float or (isinstance(dest, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(dest) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("dest must be exact")
    if type(src) is bool or type(src) is float or (isinstance(src, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(src) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("src must be exact")
    _exact_int(op, "op", 1 << 512, -(1 << 512))
    if op == 0:
        dest.storage = src  # install the vtable at (%rdi)
        return 0
    if op == 1:
        dest.storage = src  # store rsi at (%rdi)
        return 0
    if op == 2:
        dest.storage = src.storage
        return 0
    if op == 3:
        return dest.destroy()
    return 0


# --- registry --------------------------------------------------------------

class RegistryEntry:
    """A 0x70-byte registry entry (vtable 0x64d8ed0): the name
    string and the stored {manager, invoker} function."""

    def __init__(self, name, function):
        _exact_str(name, "name")
        if type(function) is bool or type(function) is float or (isinstance(function, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(function) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("function must be exact")
        self.vtable = ENTRY_VTABLE
        self.name = name
        self.function = function
        self.flag_0x48 = 1  # set by default-init at 0x5fd21f3


class RegistryNode:
    """A 0x30-byte registry node (vtable 0x64cde68): the entry
    pointer at +0x08 and the stored function at +0x10..+0x28.
    The node D2 0x5fcc700 installs the base vtable, destroys the
    stored function via manager op 3, then tail-jumps to the
    entry's D0."""

    def __init__(self, entry, function):
        if type(entry) is bool or type(entry) is float or (isinstance(entry, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(entry) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("entry must be exact")
        if type(function) is bool or type(function) is float or (isinstance(function, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(function) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("function must be exact")
        self.vtable = NODE_VTABLE
        self.entry = entry
        self.function = function

    def dtor_d2(self):
        """0x5fcc700: destroy the stored function (op 3), then the
        entry's D0 (slot 1)."""
        events = []
        if self.function is not None:
            events.append("manager-op3")
            self.function.destroy()
            self.function = None
        events.append("entry-d0")
        self.entry = None
        return events


class Registry:
    """The SystemClock registry: name -> RegistryNode. Insert
    clones the caller's function (op 2), builds the node and the
    entry, and destroys the temp function with op 3."""

    def __init__(self):
        self.nodes = {}
        self.locked = False

    def insert(self, name, function):
        """0x5fd24c0: clone the function, build the node and the
        entry, lock the registry, place the node, unlock."""
        _exact_str(name, "name")
        if type(function) is bool or type(function) is float or (isinstance(function, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(function) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("function must be exact")
        cloned = function.clone()
        entry = RegistryEntry(name, cloned)
        node = RegistryNode(entry, cloned)
        self.locked = True
        self.nodes[name] = node
        self.locked = False
        return node

    def register_builtin_system_clocks(self):
        """0x5fd27c0: register MockEnv and CompositeEnv, then
        destroy the temp functions with op 3."""
        for name, (_invoker, thunk, _mode) in INVOKERS.items():
            if name == "TimeEmulatedSystemClock":
                continue
            function = ThunkFunction(thunk, _invoker)
            self.insert(name, function)
            function.destroy()
        return list(self.nodes)

    def default_init(self):
        """0x5fd20d0: build the TimeEmulatedSystemClock entry
        inline (same shape as insert), then destroy the temp
        function with op 3."""
        invoker, thunk, _mode = INVOKERS["TimeEmulatedSystemClock"]
        function = ThunkFunction(thunk, invoker)
        self.insert("TimeEmulatedSystemClock", function)
        function.destroy()
        return self.nodes["TimeEmulatedSystemClock"]


# --- invokers and factory ---------------------------------------------------

def invoker_swap(cell, new_clock):
    """The three invokers' shared swap shape: replace the *(*rdx)
    cell, D0-delete the old clock if non-null. Returns the old
    clock (or None)."""
    _exact_list(cell, "cell")
    if type(new_clock) is bool or type(new_clock) is float or (isinstance(new_clock, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(new_clock) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("new_clock must be exact")
    old = cell[0]
    cell[0] = new_clock
    if old is not None:
        old.dtor_d0()
    return old


def make_shared_emulated(wrapped, mode, get_current_time):
    """The factory 0x60297a0: make_shared<EmulatedSystemClock>.
    Allocates 0x60 bytes, builds the in-place control block
    (vtable 0x64d1c38, counts (1, 1)), runs the Emulated C1 with
    the given mode, and returns the shared_ptr."""
    if type(wrapped) is bool or type(wrapped) is float or (isinstance(wrapped, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(wrapped) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("wrapped must be exact")
    _exact_int(mode, "mode", 1 << 512, -(1 << 512))
    _exact_callable(get_current_time, "get_current_time")
    control = ControlBlock(use=1, weak=1)
    clock = EmulatedClock.ctor_c1(wrapped, mode, get_current_time)
    return SharedPtr(clock, control)


def holder_accessor(holder):
    """The accessor 0x5fcf430: 9 bytes, returns arg+0x38 (the
    holder's wrapped-clock shared_ptr slot)."""
    _exact_obj(holder, "holder")
    _exact_tables()
    return holder.wrapped
