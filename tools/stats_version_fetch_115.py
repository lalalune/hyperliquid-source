"""Model of node #115's stats version-key fetch and its produce dispatch.

Reconstruction of the behavior pinned by
research/work-items/RE-001-stats-version-fetch-115/ (RE-001):

  caller 0x5e61ad0 (persistent-stats column-family open,
  db_impl_open.cc:744)
    -> fetch 0x606e3a0 (mode 1: format-version key, mode 2:
       compatible-version key; mode > 2 is InvalidArgument)
    -> produce dispatch: source vtable slot 0xe8, compared
       against the GOT canonical 0x5d33a90 (default produce)
       - custom slot: called directly with the value string
       - default slot: slot 0xf0 is called with a replacement
         view, a cleanup chain and an aux bundle
    -> default produce 0x5d33a90 (chases the +0x8 source chain
       for the first non-canonical slot 0xf0)
    -> forward produce 0x5d2d0e0 (canonical slot 0xf0: calls
       *(source+0x8)'s slot 0xf0)
    -> result: value decimal-parsed into *out_u64 with an OK
       Status, else NotFound with the composed message

The produce callees are virtual, so the model takes the source
side as injectable objects (FakeSource in the tests) and pins
everything else from the binary: the mode table, the dispatch
rule, the chain chase, the aux replace, the decimal parse, the
Status builder composition (first view plus ": " plus the second
view when it is non-empty), the state-init stores and the
cleanup-chain layout. The caller's Status::ToString helper
0x61cfed0 is referenced, not mapped: only the code names this
flow can produce (OK, NotFound, InvalidArgument) are pinned.

Status is the 16-byte layout pinned by PR #3202: code at +0x00,
subcode at +0x01, builder-arg byte at +0x02, message pointer at
+0x08. Code 1 is NotFound, code 4 is InvalidArgument.
"""

FORMAT_VERSION_KEY = b"__persistent_stats_format_version__"
COMPATIBLE_VERSION_KEY = b"__persistent_stats_compatible_version__"
NOT_FOUND_PREFIX = b"Persistent stats version key "
NOT_FOUND_SUFFIX = b" not found."
INVALID_MODE_MESSAGE = b"Invalid stats version key type provided"
CALLER_LOG_FORMAT = (
    b"[%s:744] Recreating persistent stats column family since "
    b"reading persistent stats version key failed. "
    b"Format key: %s, compatible key: %s")
CALLER_LOG_FILE = b"db/db_impl/db_impl_open.cc"

FETCH_ADDR = 0x606E3A0
CALLER_ADDR = 0x5E61AD0
DEFAULT_PRODUCE_ADDR = 0x5D33A90
FORWARD_PRODUCE_ADDR = 0x5D2D0E0
CHAIN_INIT_ADDR = 0x61BD0C0
CHAIN_DTOR_ADDR = 0x61BD0E0
GOT_PRODUCE_E8 = 0x64ED288
GOT_PRODUCE_F0 = 0x64ED070
CANONICAL_PRODUCE_E8 = 0x5D33A90
CANONICAL_PRODUCE_F0 = 0x5D2D0E0
SLOT_E8_VTABLES = [0x64C82C0, 0x64C9368, 0x64CB0E0,
                   0x64CB5C0, 0x64CBBC0, 0x64D97D0]
SLOT_F0_VTABLES = [0x64C82C0]
MAX_U64 = (1 << 64) - 1

OK = 0
NOT_FOUND = 1
INVALID_ARGUMENT = 4

_SUFFIX_SHIFT = {b"K": 10, b"M": 20, b"G": 30, b"T": 40}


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
    _exact_int(CALLER_ADDR, "caller addr", 1 << 512, -(1 << 512))
    _exact_bytes(CALLER_LOG_FILE, "caller log file")
    _exact_bytes(CALLER_LOG_FORMAT, "caller log format")
    _exact_int(CANONICAL_PRODUCE_E8, "canonical produce e8", 1 << 512, -(1 << 512))
    _exact_int(CANONICAL_PRODUCE_F0, "canonical produce f0", 1 << 512, -(1 << 512))
    _exact_int(CHAIN_DTOR_ADDR, "chain dtor addr", 1 << 512, -(1 << 512))
    _exact_int(CHAIN_INIT_ADDR, "chain init addr", 1 << 512, -(1 << 512))
    _exact_bytes(COMPATIBLE_VERSION_KEY, "compatible version key")
    _exact_int(DEFAULT_PRODUCE_ADDR, "default produce addr", 1 << 512, -(1 << 512))
    _exact_int(FETCH_ADDR, "fetch addr", 1 << 512, -(1 << 512))
    _exact_bytes(FORMAT_VERSION_KEY, "format version key")
    _exact_int(FORWARD_PRODUCE_ADDR, "forward produce addr", 1 << 512, -(1 << 512))
    _exact_int(GOT_PRODUCE_E8, "got produce e8", 1 << 512, -(1 << 512))
    _exact_int(GOT_PRODUCE_F0, "got produce f0", 1 << 512, -(1 << 512))
    _exact_int(INVALID_ARGUMENT, "invalid argument", 1 << 512, -(1 << 512))
    _exact_bytes(INVALID_MODE_MESSAGE, "invalid mode message")
    _exact_int(MAX_U64, "max u64", 1 << 512, -(1 << 512))
    _exact_int(NOT_FOUND, "not found", 1 << 512, -(1 << 512))
    _exact_bytes(NOT_FOUND_PREFIX, "not found prefix")
    _exact_bytes(NOT_FOUND_SUFFIX, "not found suffix")
    _exact_int(OK, "ok", 1 << 512, -(1 << 512))
    _exact_list(SLOT_E8_VTABLES, "slot e8 vtables")
    _exact_pinned(SLOT_E8_VTABLES, "slot e8 vtables")
    _exact_list(SLOT_F0_VTABLES, "slot f0 vtables")
    _exact_pinned(SLOT_F0_VTABLES, "slot f0 vtables")
    _exact_dict(_SUFFIX_SHIFT, " suffix shift")
    _exact_pinned(_SUFFIX_SHIFT, " suffix shift")

def _exact(value, name, mask=MAX_U64):
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    _exact_str(name, "name")
    _exact_int(mask, "mask", 1 << 512, -(1 << 512))
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value & mask


def _bytes(value, name):
    _exact_image_data(value, "value")
    _exact_str(name, "name")
    if isinstance(value, (bytes, bytearray)):
        return bytes(value)
    if isinstance(value, memoryview):
        try:
            return value.cast("B").tobytes()
        except (TypeError, ValueError):
            raise ValueError("%s must be a contiguous byte buffer" % name)
    raise ValueError("%s must be a bytes-like buffer" % name)


class Status:
    """The 16-byte Status: code, subcode, message (or None)."""

    def __init__(self, code=OK, subcode=0, message=None):
        _exact_int(code, "code", 1 << 512, -(1 << 512))
        _exact_int(subcode, "subcode", 1 << 512, -(1 << 512))
        if message is not None:
            if type(message) is bool or type(message) is float or (isinstance(message, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(message) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
                raise ValueError("message must be exact")
        # Code/subcode are the bytes at +0x00/+0x01.
        self.code = _exact(code, "status code", 0xFF)
        self.subcode = _exact(subcode, "status subcode", 0xFF)
        self.message = (None if message is None
                        else _bytes(message, "status message"))

    def is_ok(self):
        return _exact(self.code, "status code", 0xFF) == OK

    def __repr__(self):
        return "Status(%d, %d, %r)" % (self.code, self.subcode,
                                       self.message)


def build_status_message(view1, view2):
    """The Status builder 0x61cf670 composition: view1, plus
    ": " plus view2 when the second view is non-empty."""
    _exact_image_data(view1, "view1")
    _exact_image_data(view2, "view2")
    view1 = _bytes(view1, "first view")
    view2 = _bytes(view2, "second view")
    if view2:
        return view1 + b": " + view2
    return view1


def not_found_message(key):
    """The fetch's NotFound message: prefix + key + suffix as
    the first view, with the key as the builder's second view."""
    _exact_image_data(key, "key")
    key = _bytes(key, "key")
    return build_status_message(
        NOT_FOUND_PREFIX + key + NOT_FOUND_SUFFIX, key)


def select_key(mode):
    """The mode table: 0 leaves the key empty, 1 selects the
    format-version key, 2 the compatible-version key. Returns
    (key, None) or (None, InvalidArgument Status) for mode > 2."""
    # The mode is an int32 enum argument; a non-integer mode falls
    # through to InvalidArgument, as it did before the mask.
    if isinstance(mode, bool) or not isinstance(mode, int):
        return None, Status(INVALID_ARGUMENT, 0, INVALID_MODE_MESSAGE)
    mode &= (1 << 32) - 1
    if mode == 0:
        return b"", None
    if mode == 1:
        return FORMAT_VERSION_KEY, None
    if mode == 2:
        return COMPATIBLE_VERSION_KEY, None
    return None, Status(INVALID_ARGUMENT, 0, INVALID_MODE_MESSAGE)


def produce_path(slot_e8):
    """The dispatch rule: the source's slot 0xe8 compared against
    the GOT canonical 0x5d33a90."""
    if type(slot_e8) is bool or type(slot_e8) is float or (isinstance(slot_e8, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(slot_e8) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("slot_e8 must be exact")
    if callable(slot_e8):
        return "custom"
    if _exact(slot_e8, "slot 0xe8") == CANONICAL_PRODUCE_E8:
        return "default"
    return "custom"


def parse_u64(text):
    """The decimal parser 0x61d1540: strtoull base 10 over the
    string (leading whitespace skipped, optional sign), then one
    trailing K/M/G/T suffix shifting left 10/20/30/40. Raises
    ValueError on no digits (invalid_argument) and OverflowError
    on overflow (out_of_range); a leading '-' wraps mod 2**64
    the way strtoull negates."""
    _exact_image_data(text, "text")
    _exact_tables()
    if isinstance(text, str):
        try:
            text = text.encode("ascii")
        except UnicodeEncodeError:
            raise ValueError("invalid_argument")
    else:
        text = _bytes(text, "decimal text")
    i = 0
    while i < len(text) and text[i:i + 1] in b" \t\n\v\f\r":
        i += 1
    negative = False
    if i < len(text) and text[i:i + 1] in (b"+", b"-"):
        negative = text[i:i + 1] == b"-"
        i += 1
    start = i
    value = 0
    while i < len(text) and 0x30 <= text[i] <= 0x39:
        value = value * 10 + (text[i] - 0x30)
        if value > MAX_U64:
            raise OverflowError("out_of_range")
        i += 1
    if i == start:
        raise ValueError("invalid_argument")
    if negative:
        value = (-value) & MAX_U64
    if i < len(text):
        suffix = text[i:i + 1]
        if suffix not in _SUFFIX_SHIFT:
            raise ValueError("invalid_argument")
        value = value << _SUFFIX_SHIFT[suffix]
        if value > MAX_U64:
            raise OverflowError("out_of_range")
        i += 1
    if i != len(text):
        raise ValueError("invalid_argument")
    return value


def state_init_bytes():
    """The 0x90-byte produce state as 0x60b21f0 leaves it: all
    zero except +0x2c = 0x101, +0x78 = -1, +0x84 = 4,
    +0x88 = 0x100. The fetch then writes byte 1 at +0x2c,
    which is already the low byte of 0x101."""
    state = bytearray(0x90)
    state[0x2C:0x34] = (0x101).to_bytes(8, "little")
    state[0x78:0x80] = ((1 << 64) - 1).to_bytes(8, "little")
    state[0x84:0x88] = (4).to_bytes(4, "little")
    state[0x88:0x8A] = (0x100).to_bytes(2, "little")
    return bytes(state)


class ProduceResult:
    """What a produce call leaves behind: the out flag (nonzero
    means no value was produced), the value string, the aux flag
    and the replacement view the 0xf0 path may carry."""

    def __init__(self, flag=0, value=b"", aux_flag=0, replacement=b""):
        _exact_int(flag, "flag", 1 << 512, -(1 << 512))
        _exact_image_data(value, "value")
        _exact_int(aux_flag, "aux_flag", 1 << 512, -(1 << 512))
        _exact_image_data(replacement, "replacement")
        self.flag = _exact(flag, "produce flag", 0xFF)
        self.value = _bytes(value, "produce value")
        self.aux_flag = _exact(aux_flag, "aux flag", 0xFF)
        self.replacement = _bytes(replacement, "replacement")


def apply_produce_result(result):
    """The fetch's result protocol. Returns (Status, out_u64 or
    None). A parse failure raises, as in the binary (no handler
    is pinned in the fetch)."""
    _exact_obj(result, "result")
    # Only the arm taken is read: a nonzero flag leaves
    # value/aux/replacement unread, and the aux arm leaves the
    # plain value unread (and vice versa).
    if _exact(result.flag, "produce flag", 0xFF) != 0:
        return Status(NOT_FOUND, 0, None), None
    if _exact(result.aux_flag, "aux flag", 0xFF) != 0:
        value = _bytes(result.replacement, "replacement")
    else:
        value = _bytes(result.value, "produce value")
    if len(value) == 0:
        return Status(NOT_FOUND, 0, None), None
    return Status(OK, 0, None), parse_u64(value)


def apply_produce_result_with_message(result, key):
    """apply_produce_result with the NotFound message composed
    for the fetched key."""
    _exact_obj(result, "result")
    _exact_image_data(key, "key")
    status, out = apply_produce_result(result)
    if status.code == NOT_FOUND:
        status = Status(NOT_FOUND, 0, not_found_message(key))
    return status, out


class ChainNode:
    """One cleanup-chain node: {callback +0x00, arg1 +0x08,
    arg2 +0x10, next +0x18} (32 bytes)."""

    def __init__(self, callback=None, arg1=None, arg2=None,
                 next_node=None):
        if callback is not None:
            _exact_obj(callback, "callback")
        if type(arg1) is bool or type(arg1) is float or (isinstance(arg1, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(arg1) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("arg1 must be exact")
        if type(arg2) is bool or type(arg2) is float or (isinstance(arg2, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(arg2) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("arg2 must be exact")
        if next_node is not None:
            _exact_obj(next_node, "next_node")
        if callback is not None and not callable(callback):
            raise ValueError("chain callback must be callable or None")
        if next_node is not None and not isinstance(next_node, ChainNode):
            raise ValueError("chain next must be a ChainNode or None")
        self.callback = callback
        self.arg1 = arg1
        self.arg2 = arg2
        self.next = next_node


def chain_init():
    """The chain initializer 0x61bd0c0: callback 0, next 0."""
    return ChainNode()


def chain_destroy(head):
    """The chain destructor 0x61bd0e0: return at once on a null
    callback; otherwise call the callback with (arg1, arg2),
    then walk the next list calling each node's callback and
    freeing each node."""
    if head is not None:
        _exact_obj(head, "head")
    if not isinstance(head, ChainNode):
        raise ValueError("chain head must be a ChainNode")
    if head.callback is None:
        return
    # Walk and validate the whole chain before any callback
    # runs: a cycle or malformed node refuses atomically.
    nodes = []
    seen = set()
    node = head
    while node is not None:
        if not isinstance(node, ChainNode) or id(node) in seen:
            raise ValueError("cyclic or malformed cleanup chain")
        if node.callback is not None and not callable(node.callback):
            raise ValueError("chain callback must be callable or None")
        seen.add(id(node))
        # Snapshot the validated callback/args: an early callback
        # mutating a later node cannot change what runs.
        nodes.append((node.callback, node.arg1, node.arg2))
        node = node.next
    for callback, arg1, arg2 in nodes:
        if callback is not None:
            callback(arg1, arg2)


def call_slot_f0(source):
    """Call a source's slot 0xf0. When the slot is the canonical
    forwarder 0x5d2d0e0 it calls *(source+0x8)'s slot 0xf0 with
    the same arguments (one hop forward)."""
    _exact_obj(source, "source")
    seen = set()
    while True:
        if id(source) in seen:
            raise ValueError("cyclic slot-0xf0 forwarder chain")
        seen.add(id(source))
        slot = source.slot_f0
        if callable(slot):
            return slot()
        if _exact(slot, "slot 0xf0") != CANONICAL_PRODUCE_F0:
            raise ValueError("slot 0xf0 must be callable or canonical")
        if source.next_source is None:
            raise ValueError("canonical forwarder has no next source")
        source = source.next_source


def default_produce(source):
    """The default produce 0x5d33a90: compare the slot 0xf0 of
    the source, then *(source+0x8), then *(that+0x8) against the
    canonical 0x5d2d0e0; call the first non-canonical slot; if
    all three are canonical, call the fourth hop's slot 0xf0
    unconditionally. Afterwards, when the out flag is 0 and the
    aux flag is nonzero, the value is replaced from the aux
    view (applied by the caller through apply_produce_result)."""
    _exact_obj(source, "source")
    hop = source
    for _ in range(3):
        if hop is None:
            raise ValueError("produce chain ends before a custom slot")
        slot = hop.slot_f0
        if callable(slot):
            return call_slot_f0(hop)
        if _exact(slot, "slot 0xf0") != CANONICAL_PRODUCE_F0:
            raise ValueError("slot 0xf0 must be callable or canonical")
        hop = hop.next_source
    if hop is None:
        raise ValueError("produce chain ends before the fourth hop")
    return call_slot_f0(hop)


def fetch(mode, source):
    """The fetch 0x606e3a0 end to end. `source` carries `bound`
    (the getter result), `slot_e8` (a callable returning a
    ProduceResult, or the canonical 0x5d33a90) and `next_source`
    (the +0x8 chain for the default produce). Returns
    (Status, out_u64 or None)."""
    _exact_obj(source, "source")
    key, error = select_key(mode)
    if error is not None:
        return error, None
    if produce_path(source.slot_e8) == "custom":
        result = source.slot_e8()
    else:
        result = default_produce(source)
    if not isinstance(result, ProduceResult):
        raise ValueError("produce must return a ProduceResult")
    return apply_produce_result_with_message(result, key)


def caller_gate(status1, status2):
    """The caller's both-OK gate: both Status codes ORed; both
    zero proceeds."""
    _exact_obj(status1, "status1")
    _exact_obj(status2, "status2")
    return (_exact(status1.code, "status code", 0xFF) == OK
            and _exact(status2.code, "status code", 0xFF) == OK)


def status_to_string(status):
    """The Status::ToString helper 0x61cfed0 as used by the caller:
    the code name from its table, plus ": " plus the message when
    the Status carries one. Only the codes this flow can produce
    are pinned (OK, NotFound, InvalidArgument); other codes are
    unmapped here."""
    _exact_obj(status, "status")
    names = {OK: b"OK", NOT_FOUND: b"NotFound",
             INVALID_ARGUMENT: b"InvalidArgument"}
    code = _exact(status.code, "status code", 0xFF)
    if code not in names:
        raise ValueError("unmapped status code %d" % code)
    if code == OK:
        return names[code]
    message = (b"" if status.message is None
               else _bytes(status.message, "status message"))
    return names[code] + b": " + message


def caller_log_message(format_status_text, compatible_status_text):
    """The caller's error-log line: the format at 0x95e370 with
    the file at 0x960600 and the two Statuses' ToString results
    (built with 0x61cfed0)."""
    _exact_image_data(format_status_text, "format_status_text")
    _exact_image_data(compatible_status_text, "compatible_status_text")
    return (CALLER_LOG_FORMAT
            % (CALLER_LOG_FILE,
               _bytes(format_status_text, "format status text"),
               _bytes(compatible_status_text,
                      "compatible status text")))


def caller_fetch_both(source):
    """The caller's version fetch: mode 1 then mode 2, the
    both-OK gate, and the error-log message on failure. Returns
    (ok, value1, value2, log_or_None)."""
    _exact_obj(source, "source")
    status1, value1 = fetch(1, source)
    status2, value2 = fetch(2, source)
    if caller_gate(status1, status2):
        return True, value1, value2, None
    return False, value1, value2, caller_log_message(
        status_to_string(status1), status_to_string(status2))
