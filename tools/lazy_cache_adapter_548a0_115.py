"""Python model of the RE-001 lazy-cache adapter 0x5d548a0 (node #115).

Models only the established semantics from
research/work-items/RE-001-lazy-cache-adapter-548a0-115/:
the adapter forwards its holder's +0x320 cache slot and +0x540 value
(via the getter 0x5d54890) to the cache routine 0x61bcde0 and returns
its first argument unchanged. The cache routine, under a lock pair
(0x606ca40 acquire / 0x60d52f0 release, call-shape only), either
reports the cached state (slot +0x60 non-null: out+0 dword 11, out+4
word 0, out+8 qword 0) or, on the fresh path, copies a 25-byte key
from X into the slot, builds a 0x30-byte record with 0x61bc290
(G, X[0..31], [Y], zeroing [Y]), installs it at slot +0x60, sets the
present byte at slot +0x68, and calls the notifier 0x61bca30
(call-shape only: the model records the call but does not claim what
the notifier writes into out). Builder failure frees the unpublished
allocation at 0x61bcda6. Notifier failure jumps straight to 0x61bcdb5
and keeps the published record. Both paths release and resume.
"""

RECORD_SIZE = 0x30
KEY_SIZE = 25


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
    _exact_int(KEY_SIZE, "key size", 1 << 512, -(1 << 512))
    _exact_int(RECORD_SIZE, "record size", 1 << 512, -(1 << 512))

def _bytes_like(value, name):
    if type(value) not in (bytes, bytearray, memoryview):
        raise ValueError("value must be an exact bytes-like buffer")
    _exact_str(name, "name")
    # A raw byte buffer: list spellings refuse, multi-byte-format
    # memoryviews are measured in underlying bytes, not elements.
    if not isinstance(value, (bytes, bytearray, memoryview)):
        raise ValueError("%s must be a byte buffer" % name)
    return bytes(value)


def _qword(value, name):
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    _exact_str(name, "name")
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value & 0xFFFFFFFFFFFFFFFF


class Out:
    """The out record; writes are tracked per offset."""

    def __init__(self, name):
        _exact_str(name, "name")
        self.name = name
        self.writes = {}

    def write_dword(self, offset, value):
        _exact_int(offset, "offset", 1 << 512, -(1 << 512))
        _exact_int(value, "value", 1 << 512, -(1 << 512))
        self.writes[offset] = ("dword", value)

    def write_word(self, offset, value):
        _exact_int(offset, "offset", 1 << 512, -(1 << 512))
        _exact_int(value, "value", 1 << 512, -(1 << 512))
        self.writes[offset] = ("word", value)

    def write_qword(self, offset, value):
        _exact_int(offset, "offset", 1 << 512, -(1 << 512))
        _exact_int(value, "value", 1 << 512, -(1 << 512))
        self.writes[offset] = ("qword", value)


class Record:
    """One 0x30-byte record built by 0x61bc290."""

    def __init__(self, g, blob, moved):
        if type(g) is bool or type(g) is float or (isinstance(g, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(g) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("g must be exact")
        if type(blob) not in (bytes, bytearray, memoryview):
            raise ValueError("blob must be an exact bytes-like buffer")
        _exact_int(moved, "moved", 1 << 512, -(1 << 512))
        self.g = g
        self.blob = bytes(blob)
        self.moved = moved


class CacheSlot:
    """The cache slot object S at holder+0x320."""

    def __init__(self):
        self.key = bytearray(KEY_SIZE)
        self.record = None
        self.present = 0


class Holder:
    """The holder H: +0x320 cache slot, +0x540 getter value."""

    def __init__(self, g540):
        if type(g540) is bool or type(g540) is float or (isinstance(g540, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(g540) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("g540 must be exact")
        self.cache = CacheSlot()
        self.g540 = g540


def getter(holder):
    """The getter 0x5d54890: return [H+0x540]."""
    _exact_obj(holder, "holder")
    if holder is None:
        raise ValueError("null holder")
    return holder.g540


def build_record(g, x, y, events):
    """The builder 0x61bc290: new+0 = G, new+8..0x27 = X[0..31],
    new+0x28 = [Y], then [Y] = 0. y is a one-element list modelling
    the qword at Y, so the zeroing is observable."""
    if type(g) is bool or type(g) is float or (isinstance(g, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(g) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("g must be exact")
    if type(x) not in (bytes, bytearray, memoryview):
        raise ValueError("x must be an exact bytes-like buffer")
    if type(y) is not list:
        raise ValueError("y must be an exact list")
    if type(events) is not list:
        raise ValueError("events must be an exact list")
    x = _bytes_like(x, "X")
    if len(x) < 32:
        raise ValueError("X shorter than 32 bytes")
    if len(y) != 1:
        raise ValueError("Y must hold exactly one qword")
    moved = _qword(y[0], "[Y]")
    record = Record(g, x[:32], moved)
    y[0] = 0
    events.append(("build_record", record))
    return record


def cache_ensure(out, slot, g, x, y, notifier, events, *, allocate=None):
    """The cache routine 0x61bcde0. notifier is a callable
    (out, record) standing in for 0x61bca30; the model records its
    call but claims nothing about what it writes into out. The optional
    allocate(size) hook models success or a throw at 0x61bce89. The
    builder supplies the record object on success."""
    _exact_obj(out, "out")
    _exact_obj(slot, "slot")
    if type(g) is bool or type(g) is float or (isinstance(g, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(g) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("g must be exact")
    if type(x) is bool or type(x) is float or (isinstance(x, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(x) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("x must be exact")
    if type(y) is bool or type(y) is float or (isinstance(y, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(y) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("y must be exact")
    if type(notifier) is bool or type(notifier) is float or (isinstance(notifier, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(notifier) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("notifier must be exact")
    if type(events) is not list:
        raise ValueError("events must be an exact list")
    if allocate is not None:
        if type(allocate) is bool or type(allocate) is float or (isinstance(allocate, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(allocate) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("allocate must be exact")
    _exact_tables()
    if slot is None or out is None:
        raise ValueError("null slot or out")
    events.append(("acquire",))
    if slot.record is not None:
        out.write_dword(0x00, 11)
        out.write_word(0x04, 0)
        out.write_qword(0x08, 0)
        events.append(("release",))
        return out
    # Fresh path only: the cached arm above never reads X or Y.
    # Validate both before the key copy or allocation so a refused
    # spelling leaves the slot untouched.
    x = _bytes_like(x, "X")
    if len(x) < KEY_SIZE:
        raise ValueError("X shorter than the 25-byte key")
    if len(y) != 1:
        raise ValueError("Y must hold exactly one qword")
    _qword(y[0], "[Y]")
    slot.key[0:16] = x[0:16]
    slot.key[9:25] = x[9:25]
    events.append(("alloc", RECORD_SIZE))
    if allocate is not None:
        try:
            allocate(RECORD_SIZE)
        except Exception:
            # No pointer has been saved to the stack at this call.
            cleanup(None, events)
            raise
    try:
        record = build_record(g, x, y, events)
    except Exception:
        # The allocation belongs to this frame until publication.
        _unwind(True, events)
        raise
    slot.record = record
    slot.present = 1
    # 0x61bceb9 reloads the published pointer after writing +0x68.
    published = slot.record
    events.append(("notifier", published))
    if notifier is not None:
        try:
            notifier(out, published)
        except Exception:
            # 0x61bcebd -> 0x61bcecc -> 0x61bcdb5 skips delete.
            cleanup(None, events)
            raise
    events.append(("release",))
    return out


def cleanup(record, events):
    """The cleanup routine 0x61bcda6. An owned, unpublished
    allocation is freed first. Pass None for release only. Either way unwinding
    resumes afterwards."""
    if type(record) is bool or type(record) is float or (isinstance(record, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(record) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("record must be exact")
    if type(events) is not list:
        raise ValueError("events must be an exact list")
    _unwind(record is not None, events)


def _unwind(owns_allocation, events):
    _exact_bool(owns_allocation, "owns_allocation")
    if type(events) is not list:
        raise ValueError("events must be an exact list")
    if owns_allocation:
        events.append(("free_record", RECORD_SIZE))
    events.append(("release",))
    events.append(("resume",))


def adapter(out, holder, x, y, notifier, events, *, allocate=None):
    """The adapter 0x5d548a0: forward holder fields to the cache
    routine and return out unchanged."""
    _exact_obj(out, "out")
    _exact_obj(holder, "holder")
    if type(x) is bool or type(x) is float or (isinstance(x, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(x) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("x must be exact")
    if type(y) is bool or type(y) is float or (isinstance(y, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(y) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("y must be exact")
    if type(notifier) is bool or type(notifier) is float or (isinstance(notifier, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(notifier) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("notifier must be exact")
    if type(events) is not list:
        raise ValueError("events must be an exact list")
    if allocate is not None:
        if type(allocate) is bool or type(allocate) is float or (isinstance(allocate, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(allocate) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("allocate must be exact")
    _exact_tables()
    if holder is None:
        raise ValueError("null holder")
    slot = holder.cache
    g = getter(holder)
    cache_ensure(out, slot, g, x, y, notifier, events, allocate=allocate)
    return out
