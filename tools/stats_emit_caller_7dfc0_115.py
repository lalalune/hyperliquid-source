"""Python model for RE-001 node #115 stats-emit caller 0x5d7dfc0.

The routine is the DB dump entry (db/db_impl/db_impl.cc lines
1084-1093 in the format strings): it walks the version list under
the mutex at obj+0x700, refreshes each flagged version, produces a
per-version key object, de-duplicates the keys in a small hash
table, dispatches each new key once, invokes two registry factories
by trimmed name, emits the accumulated dump string twice, runs the
malloc-stats hook branch, calls the stats-emit routine 0x5d52020,
and cleans up.

Every claim below is pinned to the verbatim excerpts in
research/work-items/RE-001-stats-emit-caller-7dfc0-115/; the
README.md separates observations from inferences and unknowns.
The opaque callees (per-version refresh 0x5eef8a0, the rehash helper
0x5d7dda0, and the virtual produce/dispatch targets) are injectable
hooks: the model records their call-site contracts, it does not
invent their internals.
"""

SENTINEL = 0xFFFFFFFF
ROUTINE_START = 0x5D7DFC0
ROUTINE_STOP = 0x5D7E627
CLEANUP_START = 0x5D7DEDE
CLEANUP_STOP = 0x5D7DFBA

ACQUIRE = 0x606CA40
MUTEX_UNLOCK = 0x60D52F0
STRING_ASSIGN = 0x5D4AB80
VERSION_RELEASE = 0x5D911E0
STATS_EMIT = 0x5D52020
LOG_DISPATCH = 0x5FCF060
REGISTRY_LOOKUP = 0x5EEE790
TRIM_INVOKE = 0x5EEE9F0
REFRESH = 0x5EEF8A0
NOOP_HOOK = 0x5F04CE0
IDENTITY = 0x5D3A940

FORMAT_DUMPING = "[%s:1084] ------- DUMPING STATS -------"
FORMAT_DUMP = "[%s:1086] %s"
FORMAT_MALLOC = "[%s:1091] ------- Malloc STATS -------"
FORMAT_MALLOC_DUMP = "[%s:1093] %s"
FILE_NAME = "db/db_impl/db_impl.cc"
PRODUCE_NAME = "BlockCache"

# The two BSS {ptr, len} slices the routine looks up in the global
# registry. Their bytes are not in the file (BSS); only the access
# pattern is pinned, so the model names them by address.
REGISTRY_SLICE_FIRST = 0x65030E0
REGISTRY_SLICE_SECOND = 0x6502A80

# libstdc++ prime bucket counts used by _Prime_rehash_policy.
_PRIMES = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47,
           53, 59, 61, 67, 71, 73, 79, 83, 89, 97, 103, 109, 113,
           127, 131, 137, 139, 149, 151, 157, 163, 167, 173, 179,
           181, 191, 193, 197, 199, 211, 223, 227, 229, 233, 239,
           241, 251, 257, 263, 269, 271, 277, 281, 283, 293, 307,
           311, 313, 317, 331, 337, 347, 349, 353, 359, 367, 373,
           379, 383, 389, 397, 401, 409, 419, 421, 431, 433, 439,
           443, 449, 457, 461, 463, 467, 479, 487, 491, 499, 503,
           509, 521, 523, 541, 547, 557, 563, 569, 571, 577, 587,
           593, 599, 601, 607, 613, 617, 619, 631, 641, 643, 647,
           653, 659, 661, 673, 677, 683, 691, 701, 709, 719, 727,
           733, 739, 743, 751, 757, 761, 769, 773, 787, 797, 809,
           811, 821, 823, 827, 829, 839, 853, 857, 859, 863, 877,
           881, 883, 887, 907, 911, 919, 929, 937, 941, 947, 953,
           967, 971, 977, 983, 991, 997)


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
    _exact_int(ACQUIRE, "acquire", 1 << 512, -(1 << 512))
    _exact_int(CLEANUP_START, "cleanup start", 1 << 512, -(1 << 512))
    _exact_int(CLEANUP_STOP, "cleanup stop", 1 << 512, -(1 << 512))
    _exact_str(FILE_NAME, "file name")
    _exact_str(FORMAT_DUMP, "format dump")
    _exact_str(FORMAT_DUMPING, "format dumping")
    _exact_str(FORMAT_MALLOC, "format malloc")
    _exact_str(FORMAT_MALLOC_DUMP, "format malloc dump")
    _exact_int(IDENTITY, "identity", 1 << 512, -(1 << 512))
    _exact_int(LOG_DISPATCH, "log dispatch", 1 << 512, -(1 << 512))
    _exact_int(MUTEX_UNLOCK, "mutex unlock", 1 << 512, -(1 << 512))
    _exact_int(NOOP_HOOK, "noop hook", 1 << 512, -(1 << 512))
    _exact_str(PRODUCE_NAME, "produce name")
    _exact_int(REFRESH, "refresh", 1 << 512, -(1 << 512))
    _exact_int(REGISTRY_LOOKUP, "registry lookup", 1 << 512, -(1 << 512))
    _exact_int(REGISTRY_SLICE_FIRST, "registry slice first", 1 << 512, -(1 << 512))
    _exact_int(REGISTRY_SLICE_SECOND, "registry slice second", 1 << 512, -(1 << 512))
    _exact_int(ROUTINE_START, "routine start", 1 << 512, -(1 << 512))
    _exact_int(ROUTINE_STOP, "routine stop", 1 << 512, -(1 << 512))
    _exact_int(SENTINEL, "sentinel", 1 << 512, -(1 << 512))
    _exact_int(STATS_EMIT, "stats emit", 1 << 512, -(1 << 512))
    _exact_int(STRING_ASSIGN, "string assign", 1 << 512, -(1 << 512))
    _exact_int(TRIM_INVOKE, "trim invoke", 1 << 512, -(1 << 512))
    _exact_int(VERSION_RELEASE, "version release", 1 << 512, -(1 << 512))
    _exact_tuple(_PRIMES, " primes")
    _exact_pinned(_PRIMES, " primes")

def next_prime_at_least(n):
    """First prime in the libstdc++ prime list >= n (0 when n < 2)."""
    _exact_int(n, "n", 1 << 512, -(1 << 512))
    _exact_tables()
    for p in _PRIMES:
        if p >= n:
            return p
    raise ValueError("bucket count beyond modelled prime list")


class LogicError(ValueError):
    """std::logic_error from basic_string construction from null."""


class SystemError(OSError):
    """std::__throw_system_error from a failed pthread lock call."""


class AbortError(RuntimeError):
    """abort() after the mutex-unlock error report."""


class StdString:
    """A std::string with the 16-byte SSO inline buffer.

    Layout: ptr (+0x00), size (+0x08), inline buffer (+0x10, 16
    bytes). Heap form when len > 15.
    """

    SSO_LIMIT = 15

    def __init__(self, value=b""):
        _exact_image_data(value, "value")
        self._value = bytes(value)

    @property
    def data(self):
        return self._value

    def __len__(self):
        return len(self._value)

    def is_heap(self):
        return len(self._value) > self.SSO_LIMIT

    def dispose(self):
        """_M_dispose: heap form frees the buffer, SSO frees nothing."""
        freed = self._value if self.is_heap() else None
        self._value = b""
        return freed


def string_assign(dst, cstr):
    """0x5d4ab80: assign a std::string from a NUL-terminated C string.

    Raises LogicError (the binary's 'basic_string: construction from
    null is not valid') when cstr is None. SSO (len <= 15) copies
    inline; longer strings allocate. Returns dst.
    """
    _exact_obj(dst, "dst")
    if cstr is not None:
        _exact_str(cstr, "cstr")
    if cstr is None:
        raise LogicError(
            "basic_string: construction from null is not valid")
    if isinstance(cstr, str):
        cstr = cstr.encode("utf-8")
    dst._value = bytes(cstr)
    return dst


class VersionNode:
    """One node of the circular version list (+0x938 links).

    marker: the u32 at +0x00, compared against SENTINEL (0xffffffff).
    refcount: the s32 at +0x38 (lock xadd in the release routine).
    flag: the byte at +0x3c; only set nodes are processed.
    subobject: the pointer at +0x8d8, passed to the refresh callee.
    produce_obj: the pointer at +0x620, whose vtable slot +0x38 is
    the per-version produce call.
    """

    def __init__(self, marker=SENTINEL, refcount=1, flag=0,
                 subobject=None, produce_obj=None):
        _exact_int(marker, "marker", 1 << 512, -(1 << 512))
        _exact_int(refcount, "refcount", 1 << 512, -(1 << 512))
        _exact_int(flag, "flag", 1 << 512, -(1 << 512))
        if subobject is not None:
            _exact_obj(subobject, "subobject")
        if produce_obj is not None:
            _exact_obj(produce_obj, "produce_obj")
        self.marker = marker
        self.refcount = refcount
        self.flag = flag
        self.subobject = subobject
        self.produce_obj = produce_obj
        self.next = None
        # Doubly-linked-list pair unlinked on the old==2 release path.
        self.link_prev = None
        self.link_next = None

    def __repr__(self):
        return ("VersionNode(marker=%#x, refcount=%d, flag=%d)"
                % (self.marker, self.refcount, self.flag))


class VersionRelease:
    """0x5d911e0: refcount release of a version node.

    lock xadd -1 to the refcount at +0x38; the old value decides:
    old == 1 -> full teardown (hook teardown) and sized delete of
    0x9e8 bytes, returns 1; old == 2 -> unlink the +0x920/+0x930
    pair, delete the +0x930 object, then the conditional free
    (hook conditional_free) decides the rest, returns 1 when it
    frees and 0 when it does not; any other old value -> return 0.
    The opaque sub-callees (0x5d8fef0, 0x61d3c90, 0x5d8bc70,
    0x5d910e0, 0x5d8d820) are hooks, not modelled internals.
    """

    def __init__(self, teardown=None, conditional_free=None):
        if teardown is not None:
            _exact_obj(teardown, "teardown")
        if conditional_free is not None:
            _exact_obj(conditional_free, "conditional_free")
        self.teardown = teardown or (lambda node: None)
        self.conditional_free = conditional_free or (lambda node: False)
        self.calls = []

    def __call__(self, node):
        if type(node) is bool or type(node) is float or (isinstance(node, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(node) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("node must be exact")
        self.calls.append(node)
        old = node.refcount
        node.refcount = old - 1
        if old == 1:
            self.teardown(node)
            return 1
        if old == 2:
            node.link_prev = None
            node.link_next = None
            if self.conditional_free(node):
                return 1
            return 0
        return 0


def mutex_unlock(status):
    """0x60d52f0: pthread_mutex_unlock wrapper.

    Returns silently when the unlock status is 0, 0x10 or 0x6e;
    any other status prints 'pthread unlock: %s' (format at
    0x43742f, 'unlock' at 0x43948f) and aborts.
    """
    _exact_int(status, "status", 1 << 512, -(1 << 512))
    if status in (0, 0x10, 0x6E):
        return None
    raise AbortError("pthread unlock: status %#x" % status)


class LoggerSink:
    """The log sink object behind the +0x360 field.

    slot +0x40 is the level gate (GetInfoLogLevel), slot +0x18 the
    level-5 log call, slot +0x28 the general log call taking
    (level, format, va_list). The model records calls instead of
    formatting.
    """

    def __init__(self, level=2):
        _exact_int(level, "level", 1 << 512, -(1 << 512))
        self.level = level
        self.calls = []

    def get_level(self):
        return self.level

    def log_general(self, level, fmt, varargs):
        _exact_int(level, "level", 1 << 512, -(1 << 512))
        _exact_str(fmt, "fmt")
        if type(varargs) not in (list, tuple):
            raise ValueError("varargs must be an exact list or tuple")
        self.calls.append(("general", level, fmt, tuple(varargs)))

    def log_level5(self, fmt, varargs):
        _exact_str(fmt, "fmt")
        if type(varargs) not in (list, tuple):
            raise ValueError("varargs must be an exact list or tuple")
        self.calls.append(("level5", fmt, tuple(varargs)))


def log_dispatch(level, sink, fmt, file_name, *varargs):
    """0x5fcf060: level-gated log dispatch.

    When the sink is null, nothing happens. When level exceeds the
    sink's level (slot +0x40), nothing is logged. Level 5 goes to
    slot +0x18; every other admitted level goes to slot +0x28 with
    the constructed va_list whose varargs are (file_name, *varargs).
    """
    _exact_int(level, "level", 1 << 512, -(1 << 512))
    if sink is not None:
        _exact_obj(sink, "sink")
    _exact_str(fmt, "fmt")
    _exact_str(file_name, "file_name")
    if sink is None:
        return None
    if level > sink.get_level():
        return None
    if level == 5:
        sink.log_level5(fmt, (file_name,) + tuple(varargs))
    else:
        sink.log_general(level, fmt, (file_name,) + tuple(varargs))
    return None


def trim_trailing_digits(data):
    """The trailing-digit trim shared by 0x5eee790 and 0x5eee9f0.

    Counts the trailing ASCII digits ('0'..'9') and returns
    (trimmed_data, trailing_count). An all-digit input trims to
    empty with the full length as the count.
    """
    _exact_image_data(data, "data")
    count = 0
    end = len(data)
    while end > 0 and 0x30 <= data[end - 1] <= 0x39:
        end -= 1
        count += 1
    return data[:end], count


class Registry:
    """The global registry behind 0x5eee790 (global at 0x6502a40).

    Lookup by the digit-trimmed name. At most 0x14 (20) entries the
    binary scans a linked list comparing (length, bytes); above
    that it hashes with _Hash_bytes and seed 0xc70f6907 and walks
    the bucket chain comparing the stored hash, length and bytes.
    Both paths return the entry's +0x28 slot, or None on a miss.
    The model keeps one dict; the two paths are an implementation
    detail of the same lookup.
    """

    SMALL_LIMIT = 0x14
    HASH_SEED = 0xC70F6907

    def __init__(self):
        self.entries = {}

    def register(self, name, value):
        if type(name) is bool or type(name) is float or (isinstance(name, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(name) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("name must be exact")
        if type(value) is bool or type(value) is float or (isinstance(value, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(value) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("value must be exact")
        if isinstance(name, str):
            name = name.encode("utf-8")
        self.entries[bytes(name)] = value

    def lookup(self, name):
        """0x5eee790: return the entry's +0x28 slot, or None."""
        if type(name) is bool or type(name) is float or (isinstance(name, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(name) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("name must be exact")
        if isinstance(name, str):
            name = name.encode("utf-8")
        trimmed, _count = trim_trailing_digits(bytes(name))
        return self.entries.get(trimmed)


def trim_invoke(obj, entry, name, dump_string, factories):
    """0x5eee9f0: trim the name, then tail-jump to the factory.

    The factory is selected from the registry entry (its +0x08
    slot, or the double-dereferenced slot when the entry's flag bit
    is set). The model takes the factory map as an argument: the
    entry names the factory, the call appends to dump_string.
    Returns the factory's result (the binary tail-jumps, so the
    caller never sees a return frame of its own).
    """
    if type(obj) is bool or type(obj) is float or (isinstance(obj, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(obj) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("obj must be exact")
    if type(entry) is bool or type(entry) is float or (isinstance(entry, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(entry) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("entry must be exact")
    if type(name) is bool or type(name) is float or (isinstance(name, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(name) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("name must be exact")
    _exact_obj(dump_string, "dump_string")
    _exact_dict(factories, "factories")
    if entry is None:
        return None
    trimmed, _count = trim_trailing_digits(
        name if isinstance(name, bytes) else name.encode("utf-8"))
    factory = factories.get(entry)
    if factory is None:
        return None
    return factory(obj, trimmed, dump_string)


class HashTable:
    """The stack-built libstdc++ _Hashtable at rsp+0x30.

    Single-bucket start (buckets point at the inline slot), bucket
    count 1, max load factor 1.0. Nodes are 16 bytes: next at +0x00,
    key pointer at +0x08. The bucket array stores the node BEFORE
    the first node of each bucket; the before-begin chain holds
    every node in insertion order. _M_need_rehash is consulted on
    every insert with (element_count, bucket_count, 1); the exact
    trigger formula is an inference from the call shape and the
    libstdc++ prime policy, recorded as such in the README.
    """

    def __init__(self):
        self.buckets = [None]  # single-bucket start
        self.bucket_count = 1
        self.before_begin = None  # head of the node chain
        self.count = 0
        self.max_load_factor = 1.0
        self.rehashes = []  # (old_count, new_count) trace
        self.nodes = []  # nodes in insertion order (for cleanup)
        self.inserted = []  # keys ever inserted (survives cleanup)

    def _bucket_of(self, key):
        if type(key) is bool or type(key) is float or (isinstance(key, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(key) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("key must be exact")
        return (id(key) % self.bucket_count
                if self.bucket_count else 0)

    def _need_rehash(self):
        # Inference: rehash when the new element would push the
        # load past max_load_factor; grow to the next prime above
        # the required minimum bucket count.
        if self.count + 1 <= self.bucket_count * self.max_load_factor:
            return None
        needed = int((self.count + 1) / self.max_load_factor) + 1
        return next_prime_at_least(max(needed, self.bucket_count + 1))

    def find(self, key):
        """True when a node with this key pointer is already stored."""
        if type(key) is bool or type(key) is float or (isinstance(key, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(key) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("key must be exact")
        node = self.before_begin
        while node is not None:
            if node["key"] is key:
                return True
            node = node["next"]
        return False

    def insert(self, key):
        """Insert the key pointer; returns True when it was new."""
        if type(key) is bool or type(key) is float or (isinstance(key, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(key) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("key must be exact")
        if self.find(key):
            return False
        new_count = self._need_rehash()
        if new_count is not None:
            self.rehashes.append((self.bucket_count, new_count))
            self.bucket_count = new_count
            self.buckets = [None] * new_count
        node = {"key": key, "next": self.before_begin}
        self.before_begin = node
        self.nodes.append(node)
        self.inserted.append(key)
        # Rebuild the bucket heads (predecessor pointers) for the
        # new chain; the binary stores the predecessor node per
        # bucket, which the model keeps as bucket -> first node.
        bucket = self._bucket_of(key)
        self.buckets[bucket] = node
        self.count += 1
        return True

    def cleanup(self):
        """Free every node, zero the buckets, drop the array.

        Returns the list of freed nodes (the binary deletes each
        16-byte node via the before-begin chain, memsets the bucket
        array, and deletes the array only when it is not the inline
        single-bucket slot).
        """
        freed = list(self.nodes)
        self.nodes = []
        self.before_begin = None
        self.buckets = [None] * len(self.buckets)
        self.count = 0
        return freed


class StatsEmitCaller:
    """The 0x5d7dfc0 routine with injectable callee hooks.

    Hooks (all optional; defaults record calls and return the
    neutral value):
      acquire(mutex): the instrumented lock 0x606ca40.
      unlock(mutex): the mutex-unlock wrapper 0x60d52f0.
      refresh(subobject): the per-version refresh 0x5eef8a0
          (opaque here; a separate work item pins its internals).
      produce(produce_obj, name): the virtual slot +0x38 call;
          returns a key object or None.
      key_dispatch(key, sink): the virtual slot +0xd0 call, run
          only for a newly inserted key whose slot differs from
          the identity function 0x5d3a940.
      key_slot(key): returns the slot +0xd0 function identity for
          a key (default IDENTITY, i.e. no dispatch).
      registry_lookup(name): the 0x5eee790 lookup.
      emit(level, sink, fmt, file_name, *args): the 0x5fcf060 call.
      stats_emit(obj): the 0x5d52020 call.
      malloc_hook(dump_string): the 0x5f04ce0 hook; the binary's
          hook is a 5-byte no-op, so the default fills nothing.
      release(node): the 0x5d911e0 version release.
    """

    def __init__(self, obj, hooks=None):
        if type(obj) is bool or type(obj) is float or (isinstance(obj, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(obj) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("obj must be exact")
        if hooks is not None:
            _exact_dict(hooks, "hooks")
        self.obj = obj
        self.hooks = hooks or {}
        self.dump_string = StdString()
        self.table = HashTable()
        self.trace = []
        self._acquire = self.hooks.get("acquire", lambda m: None)
        self._unlock = self.hooks.get("unlock", lambda m: None)
        self._refresh = self.hooks.get("refresh", lambda s: None)
        self._produce = self.hooks.get(
            "produce", lambda o, n: None)
        self._key_dispatch = self.hooks.get(
            "key_dispatch", lambda k, s: None)
        self._key_slot = self.hooks.get(
            "key_slot", lambda k: IDENTITY)
        self._registry_lookup = self.hooks.get(
            "registry_lookup", lambda n: None)
        self._emit = self.hooks.get("emit", lambda *a: None)
        self._stats_emit = self.hooks.get("stats_emit", lambda o: None)
        self._malloc_hook = self.hooks.get(
            "malloc_hook", lambda d: None)
        self._release = self.hooks.get("release", lambda n: 0)

    # -- version-list helpers -------------------------------------
    def _head(self):
        chain = self.obj["versions_chain"]
        return chain["head"]

    def _advance(self, cur):
        """The 0x5d7e1c9 advance: release cur, move to next.

        If cur's marker differs from SENTINEL, release it; then
        cur = next; if next's marker differs, bump its refcount
        and resume at the loop head.
        """
        if type(cur) is bool or type(cur) is float or (isinstance(cur, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(cur) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("cur must be exact")
        nxt = cur.next
        if cur.marker != SENTINEL:
            self._release(cur)
        if nxt.marker != SENTINEL:
            nxt.refcount += 1
        return nxt

    def _walk(self):
        """Phase 1: the version walk with per-node work."""
        obj = self.obj
        head = self._head()
        cur = head.next
        # Entry refcount protocol: bump cur (and reload the head)
        # when the marker differs from the sentinel.
        if cur.marker != SENTINEL:
            cur.refcount += 1
            head = self._head()
            if head.marker != SENTINEL:
                head.refcount += 1
        elif head.marker != SENTINEL:
            head.refcount += 1
        while cur is not head:
            if cur.flag == 0:
                cur = self._advance(cur)
                continue
            self._unlock(obj["mutex"])
            self._refresh(cur.subobject)
            if obj["sink"] is not None:
                name = StdString()
                string_assign(name, PRODUCE_NAME)
                key = self._produce(cur.produce_obj, PRODUCE_NAME)
                name.dispose()
                if key is not None:
                    if self.table.insert(key):
                        if self._key_slot(key) != IDENTITY:
                            self._key_dispatch(key, obj["sink"])
            self._acquire(obj["mutex"])
            cur = self._advance(cur)
        # Head release dance on loop exit (0x5d7e1f8/0x5d7e4a8):
        # release the head while its marker differs, re-testing
        # after each call; the binary shows at most two calls.
        if head.marker != SENTINEL:
            self._release(head)
            if head.marker != SENTINEL:
                self._release(head)

    def _registry_phase(self):
        """Phase 2: two registry factory invocations."""
        obj = self.obj
        first = self._registry_lookup(
            obj["registry_slice_first"])
        trim_invoke(obj["factory_obj"], first,
                    obj["registry_slice_first"], self.dump_string,
                    obj["factories"])
        second = self._registry_lookup(
            obj["registry_slice_second"])
        head = self._head()
        cur = head.next
        while cur is not head:
            if cur.flag != 0:
                trim_invoke(cur.subobject, second,
                            obj["registry_slice_second"],
                            self.dump_string, obj["factories"])
            cur = cur.next

    def _emit_phase(self):
        """Phase 3: the two dump emits, malloc branch, stats emit."""
        obj = self.obj
        self._unlock(obj["mutex"])
        self._emit(1, obj["sink"], FORMAT_DUMPING, FILE_NAME)
        self._emit(1, obj["sink"], FORMAT_DUMP,
                   FILE_NAME, self.dump_string.data)
        if obj["malloc_flag"] != 0:
            # Truncate the dump string, run the hook, emit the
            # malloc stats only when the hook filled the string.
            self.dump_string = StdString()
            self._malloc_hook(self.dump_string)
            if len(self.dump_string) != 0:
                self._emit(1, obj["sink"], FORMAT_MALLOC, FILE_NAME)
                self._emit(1, obj["sink"], FORMAT_MALLOC_DUMP,
                           FILE_NAME, self.dump_string.data)
        self._stats_emit(obj)

    def _cleanup(self):
        """Free the hash nodes, clear the table, dispose the string."""
        freed = self.table.cleanup()
        self.dump_string.dispose()
        return freed

    def run(self):
        """The whole routine, in order. Returns the freed nodes."""
        obj = self.obj
        if obj["skip_flag"] != 0:
            self.dump_string.dispose()
            self.trace.append("skipped")
            return []
        self._acquire(obj["mutex"])
        self._walk()
        self._registry_phase()
        self._emit_phase()
        freed = self._cleanup()
        self.trace.append("done")
        return freed


def new_obj(**overrides):
    """A fresh owner object with the fields the routine reads."""
    head = VersionNode()
    head.next = head
    obj = {
        "skip_flag": 0,
        "mutex": object(),
        "sink": LoggerSink(),
        "malloc_flag": 0,
        "stats_ptr": object(),
        "factory_obj": object(),
        "registry_slice_first": b"first-slice",
        "registry_slice_second": b"second-slice",
        "factories": {},
        "versions_chain": {"head": head},
    }
    obj.update(overrides)
    return obj
