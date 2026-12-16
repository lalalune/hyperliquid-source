"""Model of node #115's options-map serializer 0x6097630 (RE-001).

Pins the dispatch table, the emission format, the Status propagation
and the empty-range outcome of the S0 writer behind the delimiter
pre-step 0x6098510, as read from work/hl-node-115.bin
(SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).
"""

TYPE_21 = 21
TYPE_22 = 22
FLAGS_SKIP_BIT = 0x2000

# Outcome tags returned by dispatch().
SKIP = "skip"
BLOCK_A = "block_a"
BLOCK_B = "block_b"
BLOCK_C = "block_c"

OK = 0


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
    _exact_str(BLOCK_A, "block a")
    _exact_str(BLOCK_B, "block b")
    _exact_str(BLOCK_C, "block c")
    _exact_int(FLAGS_SKIP_BIT, "flags skip bit", 1 << 512, -(1 << 512))
    _exact_int(OK, "ok", 1 << 512, -(1 << 512))
    _exact_str(SKIP, "skip")
    _exact_int(TYPE_21, "type 21", 1 << 512, -(1 << 512))
    _exact_int(TYPE_22, "type 22", 1 << 512, -(1 << 512))

def _exact(value, name):
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    _exact_str(name, "name")
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value


def _dword(value, name="dword field"):
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    _exact_str(name, "name")
    # The node holds type/verification/flags at +0xd0/+0xd4/+0xd8.
    # ConfigOptions+0x28 is also a dword (0x6097ef8).
    return _exact(value, name) & 0xFFFFFFFF


def dispatch_full(verification, flags, type_, opts_plus04, opts_plus28,
                  rec_d9_bit0, rec_d9_bit7):
    """Full dispatch including the record+0xd9 bit tests."""
    _exact_int(verification, "verification", 1 << 512, -(1 << 512))
    if _dword(verification, "verification") not in (4, 5):
        _exact_int(flags, "flags", 1 << 512, -(1 << 512))
    if (_dword(verification, "verification") not in (4, 5)
            and not _dword(flags, "flags") & FLAGS_SKIP_BIT
            and _exact(opts_plus04, "ConfigOptions+0x04") & 0xFF != 0
            and not rec_d9_bit0):
        _exact_int(type_, "type", 1 << 512, -(1 << 512))
    if (_dword(verification, "verification") not in (4, 5)
            and not _dword(flags, "flags") & FLAGS_SKIP_BIT):
        _exact_int(opts_plus04, "ConfigOptions+0x04", 1 << 512, -(1 << 512))
    if (_dword(verification, "verification") not in (4, 5)
            and not _dword(flags, "flags") & FLAGS_SKIP_BIT
            and _exact(opts_plus04, "ConfigOptions+0x04") & 0xFF != 0
            and not rec_d9_bit0
            and _dword(type_, "type") in (TYPE_21, TYPE_22)):
        _exact_int(opts_plus28, "ConfigOptions+0x28", 1 << 512, -(1 << 512))
    if (_dword(verification, "verification") not in (4, 5)
            and not _dword(flags, "flags") & FLAGS_SKIP_BIT
            and _exact(opts_plus04, "ConfigOptions+0x04") & 0xFF != 0):
        _exact_bool(rec_d9_bit0, "rec_d9_bit0")
    if (_dword(verification, "verification") not in (4, 5)
            and not _dword(flags, "flags") & FLAGS_SKIP_BIT
            and _exact(opts_plus04, "ConfigOptions+0x04") & 0xFF != 0
            and not rec_d9_bit0
            and _dword(type_, "type") in (TYPE_21, TYPE_22)
            and _dword(opts_plus28, "ConfigOptions+0x28") != 2):
        _exact_bool(rec_d9_bit7, "rec_d9_bit7")
    _exact_tables()
    # Validate each field only on the arm that reads it, so a
    # skipped entry's unread fields stay unread.
    if _dword(verification, "verification") in (4, 5):
        return SKIP, "verification in {4, 5}"
    if _dword(flags, "flags") & FLAGS_SKIP_BIT:
        return SKIP, "flags & 0x2000"
    # 0x6097747 compares only the byte at ConfigOptions+0x04.
    if _exact(opts_plus04, "ConfigOptions+0x04") & 0xFF == 0:
        return BLOCK_A, "ConfigOptions+0x04 == 0"
    if rec_d9_bit0:
        return BLOCK_B, "record+0xd9 bit 0 set (ConfigOptions copy)"
    if _dword(type_, "type") in (TYPE_21, TYPE_22):
        if _dword(opts_plus28, "ConfigOptions+0x28") == 2 \
                or not rec_d9_bit7:
            return BLOCK_C, "type in {21, 22}"
        return SKIP, "type in {21, 22} but +0x28 != 2 and +0xd9 bit 7 set"
    return SKIP, "type not in {21, 22}"


def emit_entry(prefix, name, value, delimiter):
    """The emission for one entry: prefix + name + '=' + value + delimiter.

    Returns '' when the serialized value is empty: such an entry emits
    nothing into S0.
    """
    if value != "":
        _exact_str(prefix, "prefix")
    if value != "":
        _exact_str(name, "name")
    _exact_str(value, "value")
    if value != "":
        _exact_str(delimiter, "delimiter")
    if value == "":
        return ""
    return prefix + name + "=" + value + delimiter


def serialize_map(entries, prefix="", delimiter="; ",
                  opts_plus04=0, opts_plus28=0):
    """Simulate 0x6097630 over a list of entries.

    Each entry is a dict with keys: verification, flags, type,
    name, value (the serializer's value string, '' when empty),
    serialize_error (Status code the per-entry serializer returns,
    0 for kOk), rec_d9_bit0, rec_d9_bit7.
    Returns (status_code, out_text). On a serializer error the Status
    propagates and iteration stops immediately; an empty entry list
    yields (0, '').
    """
    if type(entries) is not list:
        raise ValueError("entries must be an exact list")
    if type(prefix) is bool or type(prefix) is float or (isinstance(prefix, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(prefix) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("prefix must be exact")
    if type(delimiter) is bool or type(delimiter) is float or (isinstance(delimiter, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(delimiter) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("delimiter must be exact")
    if type(opts_plus04) is bool or type(opts_plus04) is float or (isinstance(opts_plus04, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(opts_plus04) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("opts_plus04 must be exact")
    if type(opts_plus28) is bool or type(opts_plus28) is float or (isinstance(opts_plus28, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(opts_plus28) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("opts_plus28 must be exact")
    _exact_tables()
    out = ""
    for entry in entries:
        outcome, _reason = dispatch_full(
            entry["verification"], entry["flags"], entry["type"],
            opts_plus04, opts_plus28,
            entry.get("rec_d9_bit0", False),
            entry.get("rec_d9_bit7", False))
        if outcome == SKIP:
            continue
        # The serializer Status code is one byte: 256 reads as OK.
        error = _exact(entry.get("serialize_error", 0),
                       "serialize status") & 0xFF
        if error != 0:
            return error, out
        out += emit_entry(prefix, entry["name"], entry["value"], delimiter)
    return OK, out
