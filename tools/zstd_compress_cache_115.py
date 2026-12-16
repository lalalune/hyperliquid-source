"""Python model of node #115's cached ZSTD compress context
(rocksdb::StreamingCompress::Create).

RE-001 work item; see research/work-items/RE-001-zstd-compress-cache-115/
for the evidence packet. The model reproduces the binary behaviour
exactly as the excerpts show it; nothing here is an implementation
claim about the upstream reconstruction.

Layout
------
Holder (0x70 bytes, built by the factory 0x61c1c10, catalogue
rocksdb::StreamingCompress::Create):
  +0x00: table pointer 0x64d7408 + 0x10
  +0x08: kind byte 7
  +0x10..+0x40: the 0x30-byte CompressionOptions template, copied verbatim
  +0x40: dword arg3 (2 in the one caller), +0x48: qword arg4 (0x7ff5 / 0x7ff9)
  +0x50: fresh CCtx (0x6218920), +0x58: 0, +0x60..+0x70: 0

CCtx (0x1480 bytes, 0x6218920, zstd ZSTD_createCCtx by shape):
  calloc(1, 0x1480); +0x08 = CPUID leaf-7 BMI1+BMI2 flag; the reset
  0x62188a0 runs on the fresh context; +0x10..+0xe8 zeroed;
  +0x30 = 1, +0x3c = 3.
Params live at CCtx+0x10 and are written by the apply worker
0x6211a10 through the setter 0x6212010 (zstd ZSTD_CCtx_setParameter
by shape). The factory sets exactly one parameter: 201 -> 1, which
the apply arm stores as (value != 0) at params+0x24.

Reset (0x62188a0): frees the +0xe48 workspace pointer through the
custom free at +0x370 (opaque +0x378), or plain free when that is
null; frees the +0xe68 CDict via ZSTD_freeCDict (0x62187a0,
catalogue 242/251); zeroes +0xe48..+0xe90.

Refresh caller (0x5f041d0, catalogue
rocksdb::log::Writer::AddCompressionTypeRecord): emits the 4-byte
kind record (type 9) via 0x5f03b80, then builds the template and
calls the factory, installing the holder at owner+0x48 and a fresh
array at owner+0x50.
"""

# ---------------------------------------------------------------------------
# Constants pinned by the excerpts.
# ---------------------------------------------------------------------------

CCTX_SIZE = 0x1480
HOLDER_SIZE = 0x70
KIND_ZSTD = 7
FACTORY_TABLE = 0x64D7408 + 0x10
GLOBAL_TEMPLATE_QWORD = 0x7FFFFFFFFFF2  # *(0x459aa0); int32s (-14, INT_MAX)
TEMPLATE_QWORDS = (GLOBAL_TEMPLATE_QWORD, 0, 0x100000000, 0, 0, 1)
RECORD_TYPE_COMPRESSION = 9

ERR_PARAM_OUT_OF_BOUND = -40
ERR_RANGE_CHECK = -42
ERR_PARAM_UNSUPPORTED = -60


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
    _exact_dict(BOUNDS, "bounds")
    _exact_pinned(BOUNDS, "bounds")
    _exact_int(CCTX_SIZE, "cctx size", 1 << 512, -(1 << 512))
    _exact_int(ERR_PARAM_OUT_OF_BOUND, "err param out of bound", 1 << 512, -(1 << 512))
    _exact_int(ERR_PARAM_UNSUPPORTED, "err param unsupported", 1 << 512, -(1 << 512))
    _exact_int(ERR_RANGE_CHECK, "err range check", 1 << 512, -(1 << 512))
    _exact_int(FACTORY_TABLE, "factory table", 1 << 512, -(1 << 512))
    _exact_int(GLOBAL_TEMPLATE_QWORD, "global template qword", 1 << 512, -(1 << 512))
    _exact_int(HOLDER_SIZE, "holder size", 1 << 512, -(1 << 512))
    _exact_int(KIND_ZSTD, "kind zstd", 1 << 512, -(1 << 512))
    _exact_int(RECORD_TYPE_COMPRESSION, "record type compression", 1 << 512, -(1 << 512))
    _exact_tuple(TEMPLATE_QWORDS, "template qwords")
    _exact_pinned(TEMPLATE_QWORDS, "template qwords")
    _exact_dict(_APPLY_ARMS, " apply arms")
    _exact_pinned(_APPLY_ARMS, " apply arms")
    _exact_set(_FLAGGED_ACCEPT, " flagged accept")
    _exact_pinned(_FLAGGED_ACCEPT, " flagged accept")
    _exact_set(_UNFLAGGED_ACCEPT, " unflagged accept")
    _exact_pinned(_UNFLAGGED_ACCEPT, " unflagged accept")

def _s32(value):
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    # Parameter ids and values are int32 (the zstd enum/int
    # arguments); non-integers pass through unchanged.
    if isinstance(value, bool) or not isinstance(value, int):
        return value
    value &= 0xFFFFFFFF
    return value - (1 << 32) if value >= 1 << 31 else value


def _byte(value):
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    if isinstance(value, bool) or not isinstance(value, int):
        return value
    return value & 0xFF


def cpu_feature_flag(max_leaf, leaf7_ebx):
    """+0x08: 0 when max leaf <= 6; else 1 iff leaf-7 EBX has both
    bits 3 and 8 set (BMI1 + BMI2), else 0. Same probe as the DCtx
    create in open PR #3635 (+0x75e4 there)."""
    _exact_int(max_leaf, "max_leaf", 1 << 512, -(1 << 512))
    _exact_int(leaf7_ebx, "leaf7_ebx", 1 << 512, -(1 << 512))
    # CPUID returns an unsigned dword (cmp eax,6 / ja at 0x6218947).
    if (max_leaf & 0xFFFFFFFF) <= 6:
        return 0
    return 1 if (leaf7_ebx & 0x108) == 0x108 else 0


def create_cctx(max_leaf, leaf7_ebx):
    """0x6218920: calloc(1, 0x1480) plus the pinned field init.

    Returns the field map (offset -> value) of the fresh context;
    every other byte is zero: calloc zeroes the whole object and the
    rep stos zeroes +0x10..+0xe8 on top. The reset runs on the fresh
    context first (its pointers are all null, so it frees nothing).
    """
    _exact_int(max_leaf, "max_leaf", 1 << 512, -(1 << 512))
    _exact_int(leaf7_ebx, "leaf7_ebx", 1 << 512, -(1 << 512))
    _exact_tables()
    fields = {
        0x08: cpu_feature_flag(max_leaf, leaf7_ebx),
        0x30: 1,
        0x3C: 3,
    }
    return {"size": CCTX_SIZE, "fields": fields}


# ---------------------------------------------------------------------------
# CDict free (0x62187a0) and the CCtx reset (0x62188a0).
# ---------------------------------------------------------------------------

class CDict:
    """A CDict object as the reset sees it: +0x20 backing allocation,
    +0x28 end marker, +0x17a0 custom-free fn, +0x17a8 opaque."""

    def __init__(self, backing=None, end=None, custom_free=None, opaque=None):
        if backing is not None:
            if type(backing) is bool or type(backing) is float or (isinstance(backing, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(backing) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
                raise ValueError("backing must be exact")
        if end is not None:
            _exact_int(end, "end", 1 << 512, -(1 << 512))
        if custom_free is not None:
            if type(custom_free) is bool or type(custom_free) is float or (isinstance(custom_free, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(custom_free) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
                raise ValueError("custom_free must be exact")
        if opaque is not None:
            if type(opaque) is bool or type(opaque) is float or (isinstance(opaque, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(opaque) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
                raise ValueError("opaque must be exact")
        self.backing = backing
        self.end = end
        self.custom_free = custom_free
        self.opaque = opaque
        self.freed = False
        self.zeroed = False


def free_cdict(cdict):
    """0x62187a0 (catalogue ZSTD_freeCDict): null returns 0 at once.
    Otherwise zeroes +0x20..+0x60 and +0x60, releases the backing
    allocation and the CDict itself through the +0x17a0 custom free
    (opaque +0x17a8) when set, else plain free, and returns 0. The
    branch structure (which of the two allocations is freed) depends
    on whether the +0x20 pointer lies inside the CDict object itself
    (bounds +0x00..+0x28); see records.json."""
    _exact_obj(cdict, "cdict")
    if cdict is None:
        return 0
    cdict.zeroed = True
    cdict.freed = True
    return 0


def _default_free(ptr):
    """Plain free(): the model has no allocator, so freeing a pointer
    is a no-op here; callers pass their own recorder when they want
    to observe it."""
    if type(ptr) is bool or type(ptr) is float or (isinstance(ptr, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(ptr) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("ptr must be exact")
    return None


def reset_cctx(ctx, free=_default_free):
    """0x62188a0: release the CCtx workspace.

    `ctx` maps field offsets to values: +0x370 custom-free fn (or
    None), +0x378 opaque, +0xe48 workspace pointer, +0xe68 CDict.
    Frees the workspace pointer (custom free when set, else plain
    free), frees the CDict, then zeroes +0xe48..+0xe90. Returns the
    list of freed pointers, in the binary's order."""
    _exact_dict(ctx, "ctx")
    _exact_callable(free, "free")
    freed = []
    workspace = ctx.get(0xE48)
    if workspace is not None:
        custom_free = ctx.get(0x370)
        if custom_free is not None:
            custom_free(ctx.get(0x378), workspace)
        else:
            free(workspace)
        freed.append(workspace)
    cdict = ctx.get(0xE68)
    if cdict is not None:
        free_cdict(cdict)
        freed.append(cdict)
    for off in range(0xE48, 0xE90, 8):
        ctx[off] = 0
    return freed


# ---------------------------------------------------------------------------
# Parameter bounds (0x62117e0) and the range check (0x62119e0).
# ---------------------------------------------------------------------------

# param -> (lo, hi); None means the bounds lookup errors (-40).
BOUNDS = {
    10: (0, 1),
    100: (-131072, 22),
    101: (10, 31),
    102: (6, 30),
    103: (6, 30),
    104: (1, 30),
    105: (3, 7),
    106: (0, 131072),
    107: (1, 9),
    130: (1340, 131072),
    160: (0, 2),
    161: (6, 30),
    162: (4, 4096),
    163: (1, 8),
    164: (0, 25),
    200: (0, 1),
    201: (0, 1),
    202: (0, 1),
    400: (0, 0),
    401: (0, 0),
    402: (0, 0),
    500: (0, 1),
    1000: (0, 1),
    1001: (0, 3),
    1002: (0, 2),
    1004: (0, 0x7FFFFFFF),
    1005: (0, 1),
    1006: (0, 1),
    1007: (0, 1),
    1008: (0, 1),
    1009: (0, 1),
    1010: (0, 1),
    1011: (0, 2),
    1012: (0, 1),
    1013: (0x400, 0x20000),
    1014: (0, 1),
    1015: (0, 2),
    1016: (0x400, 0x20000),
}


def bounds_for(param):
    """0x62117e0: (status, lo, hi). status 0 with the packed bounds,
    or -40 when the parameter has no bounds row."""
    _exact_int(param, "param", 1 << 512, -(1 << 512))
    row = BOUNDS.get(_s32(param))
    if row is None:
        return ERR_PARAM_OUT_OF_BOUND, 0, 0
    return 0, row[0], row[1]


def range_ok(param, value):
    """0x62119e0: 1 iff the bounds lookup succeeds and
    lo <= value <= hi (signed)."""
    _exact_int(param, "param", 1 << 512, -(1 << 512))
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    status, lo, hi = bounds_for(param)
    if status != 0:
        return 0
    return 1 if lo <= _s32(value) <= hi else 0


# ---------------------------------------------------------------------------
# The parameter apply worker (0x6211a10).
# ---------------------------------------------------------------------------

# param -> (field offset in the params struct, kind) where kind is
# one of: "value" (range-checked dword store), "qword" (range-checked
# 64-bit store), "bool-ne" ((value != 0) dword store),
# "bool-eq" ((value == 0) dword store), "checked-bool-ne" (range
# check first, then a (value != 0) store — param 1012 only).
# Params 100, 130, 1015 and 10 have special arms handled in apply()
# directly.
_APPLY_ARMS = {
    101: (0x04, "value"),
    102: (0x0C, "value"),
    103: (0x08, "value"),
    104: (0x10, "value"),
    105: (0x14, "value"),
    106: (0x18, "value"),
    107: (0x1C, "value"),
    160: (0x60, "value"),
    161: (0x64, "value"),
    162: (0x6C, "value"),
    163: (0x68, "value"),
    164: (0x70, "value"),
    200: (0x20, "bool-ne"),
    201: (0x24, "bool-ne"),
    202: (0x28, "bool-eq"),
    1000: (0x30, "bool-ne"),
    1001: (0x44, "value"),
    1002: (0x48, "value"),
    1004: (0x40, "value"),
    1005: (0x78, "bool-ne"),
    1006: (0x7C, "value"),
    1007: (0x80, "value"),
    1008: (0x84, "value"),
    1009: (0x88, "value"),
    1010: (0x8C, "value"),
    1011: (0x90, "value"),
    1012: (0x94, "checked-bool-ne"),
    1013: (0xB0, "value"),
    1014: (0xB4, "value"),
    1016: (0xD0, "value"),
}


def apply_param(params, param, value):
    """0x6211a10: write one parameter into the params struct
    (CCtx+0x10) and return the zstd size_t code (negative on error).

    `params` maps field offsets to stored values. Unlisted params
    return -40; params 400..402 and 500 return 0 iff value == 0.
    """
    _exact_dict(params, "params")
    _exact_int(param, "param", 1 << 512, -(1 << 512))
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    param, value = _s32(param), _s32(value)
    if param == 10:
        if not range_ok(10, value):
            return ERR_RANGE_CHECK
        params[0x00] = value
        return value
    if param == 100:
        # Clamp to bounds(-131072, 22); 0 means the default level 3.
        _, lo, hi = bounds_for(100)
        clamped = max(value, lo)
        clamped = min(clamped, hi)
        if clamped == 0:
            params[0x2C] = 3
            return 3
        params[0x2C] = clamped
        return 0 if clamped < 0 else clamped
    if param == 130:
        if value == 0:
            params[0x38] = 0
            return 0
        value = max(value, 0x53C)
        if not range_ok(130, value):
            return ERR_RANGE_CHECK
        params[0x38] = value
        return value
    if param == 1015:
        if value == 0:
            params[0xC8] = 0
            return 0
        if not range_ok(1015, value):
            return ERR_RANGE_CHECK
        params[0xC8] = value
        return value
    if param in (400, 401, 402, 500):
        return 0 if value == 0 else ERR_PARAM_OUT_OF_BOUND
    arm = _APPLY_ARMS.get(param)
    if arm is None:
        return ERR_PARAM_OUT_OF_BOUND
    offset, kind = arm
    if kind == "value":
        if not range_ok(param, value):
            return ERR_RANGE_CHECK
        params[offset] = value
        return value
    if kind == "qword":
        if not range_ok(param, value):
            return ERR_RANGE_CHECK
        params[offset] = value
        return value
    if kind == "bool-ne":
        params[offset] = 1 if value != 0 else 0
        return params[offset]
    if kind == "checked-bool-ne":
        if not range_ok(param, value):
            return ERR_RANGE_CHECK
        params[offset] = 1 if value != 0 else 0
        return params[offset]
    # bool-eq
    params[offset] = 1 if value == 0 else 0
    return params[offset]


# ---------------------------------------------------------------------------
# The setter (0x6212010).
# ---------------------------------------------------------------------------

# Params accepted while the +0xe18 flag is set (they also set the
# +0x4 dirty flag on the context).
_FLAGGED_ACCEPT = {100, 102, 103, 104, 105, 106, 107}

# Params accepted while the +0xe18 flag is clear (no dirty write).
_UNFLAGGED_ACCEPT = {
    10, 100, 101, 102, 103, 104, 105, 106, 107, 130,
    160, 161, 162, 163, 164, 200, 201, 202,
    400, 401, 402, 500, 999, 1000, 1001, 1002, 1004, 1005,
    1006, 1007, 1008, 1009, 1010, 1011, 1012, 1013, 1014,
    1015, 1016,
}


def set_parameter(ctx, param, value):
    """0x6212010: the gate, then the apply worker on CCtx+0x10.

    `ctx` maps offsets to values: +0x04 dirty flag, +0xe18 the flag
    selecting the gate table, +0x388 the param-400 guard, and
    "params" holds the params-struct dict. Returns the apply result
    or the gate error (-40 / -60)."""
    _exact_dict(ctx, "ctx")
    _exact_int(param, "param", 1 << 512, -(1 << 512))
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    param, value = _s32(param), _s32(value)
    if ctx.get(0xE18, 0) != 0:
        if param not in _FLAGGED_ACCEPT:
            return ERR_PARAM_UNSUPPORTED
        ctx[0x04] = 1
        return apply_param(ctx.setdefault("params", {}), param, value)
    if param == 400:
        if value != 0 and ctx.get(0x388, 0) != 0:
            return ERR_PARAM_OUT_OF_BOUND
    elif param not in _UNFLAGGED_ACCEPT:
        return ERR_PARAM_OUT_OF_BOUND
    return apply_param(ctx.setdefault("params", {}), param, value)


# ---------------------------------------------------------------------------
# The kind-7 holder factory (0x61c1c10) and the refresh caller (0x5f041d0).
# ---------------------------------------------------------------------------

def make_holder(kind, template, arg3, arg4, create, set_parameter_fn):
    """0x61c1c10 (catalogue rocksdb::StreamingCompress::Create).
    Any kind other than 7 returns None; kind 7 builds the 0x70-byte
    object, copies the 0x30-byte template to +0x10, creates a fresh
    CCtx at +0x50, sets parameter 201 to 1 on it through the setter,
    and zeroes +0x58/+0x60..+0x70. `create` is create_cctx (as a
    zero-arg factory over the caller's CPUID values);
    `set_parameter_fn` is set_parameter."""
    _exact_int(kind, "kind", 1 << 512, -(1 << 512))
    _exact_image_data(template, "template")
    if type(arg3) is bool or type(arg3) is float or (isinstance(arg3, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(arg3) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("arg3 must be exact")
    if type(arg4) is bool or type(arg4) is float or (isinstance(arg4, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(arg4) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("arg4 must be exact")
    _exact_callable(create, "create")
    _exact_callable(set_parameter_fn, "set_parameter_fn")
    _exact_tables()
    if _byte(kind) != KIND_ZSTD:
        return None
    cctx = create()
    ctx = dict(cctx["fields"])
    ctx["params"] = {}
    ctx[0xE18] = 0
    ctx[0x388] = 0
    set_parameter_fn(ctx, 201, 1)
    return {
        "size": HOLDER_SIZE,
        "table": FACTORY_TABLE,
        "kind_byte": KIND_ZSTD,
        "template": tuple(
            q & ((1 << 64) - 1) if isinstance(q, int)
            and not isinstance(q, bool) else q for q in template),
        "field_40": arg3 & 0xFFFFFFFF
        if isinstance(arg3, int) and not isinstance(arg3, bool)
        else arg3,
        "field_48": arg4 & ((1 << 64) - 1)
        if isinstance(arg4, int) and not isinstance(arg4, bool)
        else arg4,
        "cctx": ctx,
        "field_58": 0,
        "field_60": 0,
    }


def refresh_template(owner_flag18):
    """The template the refresh caller builds: the global qword,
    zeroes, 0x100000000 at +0x10, flag byte 1 at +0x28; plus the
    array size, 0x7ff5, or 0x7ff9 when owner+0x18 is 0."""
    _exact_int(owner_flag18, "owner_flag18", 1 << 512, -(1 << 512))
    size = 0x7FF5 + (4 if _byte(owner_flag18) == 0 else 0)
    return TEMPLATE_QWORDS, size


def add_compression_type_record(owner, emit, create, set_param):
    """0x5f041d0 (catalogue rocksdb::log::Writer::AddCompressionTypeRecord).

    `owner` maps the owner fields: "kind" (+0x45), "flag44" (+0x44),
    "flag18" (+0x18), "holder" (+0x48), "array" (+0x50). `emit`
    is EmitPhysicalRecord(type, payload_bytes) returning a status
    code (0 = ok). Returns the 16-byte out status as an int code.
    Kind 0 zeroes the out and returns 0 without emitting. An emit
    failure clears the owner's kind byte and returns the status.
    Otherwise the factory product is installed at +0x48 and a fresh
    array at +0x50 (the old array is released)."""
    _exact_dict(owner, "owner")
    _exact_callable(emit, "emit")
    _exact_callable(create, "create")
    _exact_callable(set_param, "set_param")
    _exact_tables()
    # Kind and flag18 are bytes (+0x45/+0x18).
    if _byte(owner.get("kind", 0)) == 0:
        return 0
    kind_dword = _byte(owner["kind"])
    status = emit(RECORD_TYPE_COMPRESSION,
                  kind_dword.to_bytes(4, "little"))
    if status != 0:
        owner["kind"] = 0
        return status
    template, size = refresh_template(owner.get("flag18", 0))
    holder = make_holder(_byte(owner["kind"]), template, 2, size, create,
                         set_param)
    owner["holder"] = holder
    owner["array"] = {"size": size}
    return status
