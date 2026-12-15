"""Node #115 value serializer 0x60ba600 (RE-001).

The serializer turns one Find-pipeline value into its text form.
It is the single documented boundary of the RE-001-registry-find-115
(#3485) packet: its 25 per-kind rules are pinned here, end to end,
with the helpers that make each rule observable.

    serialize(kind, value, enum_maps) -> (ok, text)

ABI (from the excerpt): ``serialize(value_ptr, kind, out_string*)`` --
rdi is the value, esi is the kind (0..0x18), rdx is the out
``std::string``; it returns 1 and fills out on success, 0 with out
untouched when the kind is not handled. Kinds 0x11..0x16 and any kind
above 0x18 are unhandled. The model returns ``(False, None)`` for
those, exactly as the binary leaves out alone.

Kind rules (jump table at 0x978650, 25 entries, 19 distinct targets):

    kind  value read        rule
    ----  ----------------  ----------------------------------------------
    0     u8 at *value      "true" / "false" (literals 0x43f883 / 0x430e89)
    1     i32 at *value     signed decimal via int_to_string 0x5f06bb0
    2     i32 at *value     same helper, same value (identical behaviour)
    3     i64 at *value     signed decimal (abs + '-' fill, INT64_MIN ok)
    4     u32 at *value     unsigned decimal (two-digit table loop)
    5     u8 at *value      signed decimal via int_to_string (zero-extended)
    6     u32 at *value     unsigned decimal (second copy of kind 4)
    7     u64 at *value     unsigned decimal (two-digit table loop)
    8     u64 at *value     unsigned decimal (second copy of kind 7)
    9     (ptr, len) pair   backslash-escaped copy (escape_copy 0x61d0f30)
    10    f64 at *value     "%f" via vsnprintf (snprintf_string 0x60ba450)
    11    u8 at *value      enum name, map 0x65070a0
    12    u8 at *value      enum name, map 0x6507060
    13    u8 at *value      enum name, map 0x6507120
    14    u32 at *value     enum name, map 0x6507020 (the one u32 map)
    15    u8 at *value      enum name, map 0x6507160
    16    u8 at *value      enum name, map 0x65070e0
    17-22 --               unhandled, returns 0
    23    (ptr, len) pair   UPPERCASE hex (hex_encode 0x61c7e30, flag 1)
    24    u8 at *value      enum name, map 0x6506fe0

The decimal paths are the libstdc++ ``__to_chars`` shape: the digit
count is computed from magnitude thresholds, the string is built
filled with ``'-'`` (signed) or NUL (unsigned), and the digits are
written from the end two at a time from a 200-byte two-digit table
("00".."99", reloaded from the same 13 .rodata chunks at every site).
The model implements that table loop literally instead of calling
``str()`` on the whole value, so the table itself is exercised.

The seven enum maps live in .bss (runtime-built, see #3560); the
model takes them as harness-injected ``EnumMap`` objects keyed by
their global address, never as binary reads. The enum lookup the
serializer inlines is a plain linear walk of the head list at
map+0x10 (node: next +0x00, name string +0x08, key +0x28) -- it does
NOT use the hash-bucket walk the #3560 parsers use in the other
direction. A miss returns 0 with out untouched.

Escape rules (escape_copy 0x61d0f30 with predicate 0x61d0e90 and
letter 0x61d0f00): a byte is escaped iff it is 0x0a, 0x0d, '#' (0x23),
':' (0x3a) or '\\\\' (0x5c); the escape is '\\\\' + letter, where the
letter is 'n' for 0x0a, 'r' for 0x0d, and the byte itself otherwise.
Every other byte -- including 0x5d..0x7f, 0x80..0xff and NUL -- is
copied raw. This is the inverse of the escape decoder 0x61d0ee0
pinned by #3560.

Hex rules (hex_encode 0x61c7e30 with hexchar 0x61c7da0): with the
flag the serializer passes (1), each byte becomes two UPPERCASE hex
chars (hexchar adds 0x37 past 9, so 10..15 -> 'A'..'F'); with
flag 0 the helper copies the input raw instead. The flag-0 path is
modelled (and tested) even though the serializer never takes it.

Native-width reads: each kind reads exactly the width in the
table above (u8/i32/i64/u32/u64 at *value, kind in esi), so bits
above that width never participate -- a kind-1 raw 0xffffffff is
-1, a kind-0 raw 256 is byte 0 ("false"), a kind-14 key is the
low dword. In-range values are unchanged.

Double rules: snprintf_string 0x60ba450 calls the function pointer
in GOT 0x64ed730 -- vsnprintf@GLIBC_2.2.5 -- with a 328-byte stack
buffer and the format "%f" (literal 0x432165), then installs the
result in the out string. ``"%f" % value`` in Python is the same
C ``%f`` (six decimals, correctly rounded); every finite double
fits the 328-byte buffer, so no truncation is modelled.
"""

import math

# --- addresses -----------------------------------------------------------

SERIALIZER = 0x60BA600
SERIALIZER_END = 0x60BB855
INT_TO_STRING = 0x5F06BB0
SNPRINTF_STRING = 0x60BA450
ESCAPE_COPY = 0x61D0F30
ESCAPE_COPY_CLEANUP = 0x61D0F1C
ESCAPE_PREDICATE = 0x61D0E90
ESCAPE_LETTER = 0x61D0F00
HEX_ENCODE = 0x61C7E30
HEXCHAR = 0x61C7DA0
MOVE_ASSIGN = 0x60B79E0

JUMP_TABLE = 0x978650
KIND_COUNT = 25
KIND_MAX = 0x18
UNSUPPORTED_KINDS = frozenset(range(0x11, 0x17))

# kind -> jump-table target, decoded from the binary (verify.py
# re-decodes the table at 0x978650 and requires an exact match).
KIND_TARGETS = {
    0: 0x60BAB78, 1: 0x60BA678, 2: 0x60BA678, 3: 0x60BA8A8,
    4: 0x60BAF78, 5: 0x60BAF60, 6: 0x60BAD90, 7: 0x60BABB0,
    8: 0x60BA6B0, 9: 0x60BB2B0, 10: 0x60BB280, 11: 0x60BB240,
    12: 0x60BB200, 13: 0x60BB1C0, 14: 0x60BB180, 15: 0x60BB140,
    16: 0x60BAAF8, 17: 0x60BA648, 18: 0x60BA648, 19: 0x60BA648,
    20: 0x60BA648, 21: 0x60BA648, 22: 0x60BA648, 23: 0x60BAAC8,
    24: 0x60BAB40,
}

BOOL_FALSE_LITERAL = 0x430E89   # "false"
BOOL_TRUE_LITERAL = 0x43F883    # "true"
DOUBLE_FORMAT_LITERAL = 0x432165  # "%f"
DOUBLE_FORMAT_BUFFER = 328
VSNPRINTF_GOT = 0x64ED730

# The 13 .rodata chunks the decimal paths reload the table from
# (12 movaps at rsp+0x30+16*i, then one movups at rsp+0xe9).
DIGITS_TABLE_CHUNKS = (
    0x451750, 0x453230, 0x456910, 0x453E00, 0x451DB0, 0x452BA0,
    0x455590, 0x456240, 0x456920, 0x4528D0, 0x456250, 0x453240,
    0x454870,
)
DIGITS_TABLE = "".join("%02d" % i for i in range(100))
DIGITS_TABLE_SHA256 = (
    "bedfbc17dfedc3a783c817da8b2eec13baff8e36c4e6a61c346332973895315a"
)

# Bit-test mask in escape_predicate 0x61d0e90: bits {0, 23, 57} over
# (byte - 0x23) select '#', ':' and '\\'.
ESCAPE_MASK = 0x0200000000800001

# kind -> enum-map global (the seven .bss maps, cf. #3560)
ENUM_MAPS = {
    11: 0x65070A0,
    12: 0x6507060,
    13: 0x6507120,
    14: 0x6507020,   # the one u32 map
    15: 0x6507160,
    16: 0x65070E0,
    24: 0x6506FE0,
}

INT32_MIN = -(2 ** 31)
INT32_MAX = 2 ** 31 - 1
UINT32_MAX = 2 ** 32 - 1
INT64_MIN = -(2 ** 63)
INT64_MAX = 2 ** 63 - 1
UINT64_MAX = 2 ** 64 - 1


def _serializer_int(value, label):
    # Kind (esi) and every numeric value read are native-width
    # integers: mask genuine ints to the read width at the read
    # site, but refuse bool/non-integer inputs instead of letting
    # True/1.0 alias a dword/qword or crashing with TypeError.
    if type(value) is not int:
        raise ValueError("%s is not an integer value: %r" % (label, value))
    return value


# --- decimal via the two-digit table -------------------------------------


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
    _exact_int(BOOL_FALSE_LITERAL, "bool false literal", 1 << 512, -(1 << 512))
    _exact_int(BOOL_TRUE_LITERAL, "bool true literal", 1 << 512, -(1 << 512))
    _exact_str(DIGITS_TABLE, "digits table")
    _exact_tuple(DIGITS_TABLE_CHUNKS, "digits table chunks")
    _exact_pinned(DIGITS_TABLE_CHUNKS, "digits table chunks")
    _exact_str(DIGITS_TABLE_SHA256, "digits table sha256")
    _exact_int(DOUBLE_FORMAT_BUFFER, "double format buffer", 1 << 512, -(1 << 512))
    _exact_int(DOUBLE_FORMAT_LITERAL, "double format literal", 1 << 512, -(1 << 512))
    _exact_dict(ENUM_MAPS, "enum maps")
    _exact_pinned(ENUM_MAPS, "enum maps")
    _exact_int(ESCAPE_COPY, "escape copy", 1 << 512, -(1 << 512))
    _exact_int(ESCAPE_COPY_CLEANUP, "escape copy cleanup", 1 << 512, -(1 << 512))
    _exact_int(ESCAPE_LETTER, "escape letter", 1 << 512, -(1 << 512))
    _exact_int(ESCAPE_MASK, "escape mask", 1 << 512, -(1 << 512))
    _exact_int(ESCAPE_PREDICATE, "escape predicate", 1 << 512, -(1 << 512))
    _exact_int(HEXCHAR, "hexchar", 1 << 512, -(1 << 512))
    _exact_int(HEX_ENCODE, "hex encode", 1 << 512, -(1 << 512))
    _exact_int(INT32_MAX, "int32 max", 1 << 512, -(1 << 512))
    _exact_int(INT32_MIN, "int32 min", 1 << 512, -(1 << 512))
    _exact_int(INT64_MAX, "int64 max", 1 << 512, -(1 << 512))
    _exact_int(INT64_MIN, "int64 min", 1 << 512, -(1 << 512))
    _exact_int(INT_TO_STRING, "int to string", 1 << 512, -(1 << 512))
    _exact_int(JUMP_TABLE, "jump table", 1 << 512, -(1 << 512))
    _exact_int(KIND_COUNT, "kind count", 1 << 512, -(1 << 512))
    _exact_int(KIND_MAX, "kind max", 1 << 512, -(1 << 512))
    _exact_dict(KIND_TARGETS, "kind targets")
    _exact_pinned(KIND_TARGETS, "kind targets")
    _exact_int(MOVE_ASSIGN, "move assign", 1 << 512, -(1 << 512))
    _exact_int(SERIALIZER, "serializer", 1 << 512, -(1 << 512))
    _exact_int(SERIALIZER_END, "serializer end", 1 << 512, -(1 << 512))
    _exact_int(SNPRINTF_STRING, "snprintf string", 1 << 512, -(1 << 512))
    _exact_int(UINT32_MAX, "uint32 max", 1 << 512, -(1 << 512))
    _exact_int(UINT64_MAX, "uint64 max", 1 << 512, -(1 << 512))
    if type(UNSUPPORTED_KINDS) is not frozenset:
        raise ValueError("unsupported kinds must be an exact frozenset")
    _exact_pinned(UNSUPPORTED_KINDS, "unsupported kinds")
    _exact_int(VSNPRINTF_GOT, "vsnprintf got", 1 << 512, -(1 << 512))

def _decimal_u64(value):
    """Unsigned decimal, the binary's two-digit-table loop.

    Takes value % 100 two digits at a time from DIGITS_TABLE, then
    the leading one or two digits -- the same order the binary
    writes them from the end of the string backwards.
    """
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    value = _serializer_int(value, "value") & UINT64_MAX
    if value == 0:
        return "0"
    pairs = []
    v = value
    while v >= 100:
        v, rem = divmod(v, 100)
        pairs.append(DIGITS_TABLE[2 * rem:2 * rem + 2])
    if v >= 10:
        pairs.append(DIGITS_TABLE[2 * v:2 * v + 2])
    else:
        pairs.append(DIGITS_TABLE[2 * v + 1])
    return "".join(reversed(pairs))


def _decimal_u32(value):
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    value = _serializer_int(value, "value") & UINT32_MAX
    return _decimal_u64(value)


def _decimal_i64(value):
    """Signed decimal: '-' + the unsigned decimal of the magnitude.

    The binary takes the absolute value in 64-bit arithmetic, so
    INT64_MIN formats as "-9223372036854775808" (magnitude 2**63).
    """
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    value = _serializer_int(value, "value") & UINT64_MAX
    if value > INT64_MAX:
        value -= 1 << 64
    if value < 0:
        return "-" + _decimal_u64((-value) & UINT64_MAX)
    return _decimal_u64(value)


def int_to_string(value):
    """0x5f06bb0: signed 32-bit decimal (``std::to_string(int)``).

    INT32_MIN formats as "-2147483648" (magnitude 2**31). The
    argument is the int in edi: read at native width, a raw
    0xffffffff is -1 and bits above the dword never participate.
    """
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    value = _serializer_int(value, "value") & UINT32_MAX
    if value > INT32_MAX:
        value -= 1 << 32
    if value < 0:
        return "-" + _decimal_u32((-value) & UINT32_MAX)
    return _decimal_u32(value)


# --- escape helpers -------------------------------------------------------


def escape_predicate(byte):
    """0x61d0e90: does this byte need a backslash escape?

    True for 0x0a, 0x0d, '#' (0x23), ':' (0x3a) and '\\\\' (0x5c)
    only. The mask in the bit-test arm is 0x0200000000800001,
    bits {0, 23, 57} over (byte - 0x23); bytes above 0x5c fall
    through to an early return-0, so 0x5d..0x7f and 0x80..0xff
    are NOT escaped.
    """
    _exact_int(byte, "byte", 1 << 512, -(1 << 512))
    byte = _serializer_int(byte, "byte")
    if not 0 <= byte <= 0xFF:
        raise ValueError("byte out of range: %r" % (byte,))
    if byte > 0x5C:
        return False
    if byte > 0x22:
        return (ESCAPE_MASK >> (byte - 0x23)) & 1 == 1
    if byte == 0x0A:
        return True
    return byte == 0x0D


def escape_letter(byte):
    """0x61d0f00: the letter after the backslash.

    0x0a -> 'n', 0x0d -> 'r', anything else -> the byte itself.
    """
    _exact_int(byte, "byte", 1 << 512, -(1 << 512))
    byte = _serializer_int(byte, "byte")
    if not 0 <= byte <= 0xFF:
        raise ValueError("byte out of range: %r" % (byte,))
    if byte == 0x0A:
        return 0x6E  # 'n'
    if byte == 0x0D:
        return 0x72  # 'r'
    return byte


def escape_copy(data):
    """0x61d0f30: backslash-escape a (ptr, len) value into a string."""
    _exact_image_data(data, "data")
    out = bytearray()
    for byte in bytes(data):
        if escape_predicate(byte):
            out.append(0x5C)
            out.append(escape_letter(byte))
        else:
            out.append(byte)
    return bytes(out)


# --- hex helpers ----------------------------------------------------------


def hexchar(nibble):
    """0x61c7da0: nibble -> UPPERCASE hex char ('0'-'9', 'A'-'F')."""
    _exact_int(nibble, "nibble", 1 << 512, -(1 << 512))
    nibble = _serializer_int(nibble, "nibble")
    if not 0 <= nibble <= 0xF:
        raise ValueError("nibble out of range: %r" % (nibble,))
    if nibble <= 9:
        return 0x30 + nibble
    return 0x37 + nibble


def hex_encode(data, uppercase_flag):
    """0x61c7e30: bytes -> hex string (flag 1) or raw copy (flag 0).

    The serializer always passes flag 1 (UPPERCASE hex, two chars
    per byte). With flag 0 the helper replaces out with the raw
    input bytes instead -- modelled and tested, never taken here.
    """
    _exact_image_data(data, "data")
    _exact_int(uppercase_flag, "uppercase_flag", 1 << 512, -(1 << 512))
    data = bytes(data)
    if not uppercase_flag:
        return data
    out = bytearray()
    for byte in data:
        out.append(hexchar(byte >> 4))
        out.append(hexchar(byte & 0xF))
    return bytes(out)


# --- double ---------------------------------------------------------------


def format_double(value):
    """Kind 10: "%f" via vsnprintf into a 328-byte buffer."""
    _exact_float(value, "value")
    if not isinstance(value, float):
        raise ValueError("double kind needs a float: %r" % (value,))
    text = "%f" % value
    if len(text) >= DOUBLE_FORMAT_BUFFER:
        raise ValueError("%%f output exceeds the 328-byte buffer")
    return text


# --- enum maps ------------------------------------------------------------


class EnumMap:
    """One harness-injected enum map: {key int: name str}.

    The binary's node layout is next +0x00, name string +0x08,
    key +0x28; the serializer walks the head list at map+0x10
    linearly and returns the first node whose key matches.
    """

    def __init__(self, entries):
        _exact_dict(entries, "entries")
        self.entries = dict(entries)

    def lookup(self, key):
        _exact_int(key, "key", 1 << 512, -(1 << 512))
        return self.entries.get(key)


# --- the serializer -------------------------------------------------------


def serialize(kind, value, enum_maps=None):
    """0x60ba600: serialize one value. Returns (ok, text).

    ``value`` is an int for the numeric/bool/enum kinds, a float
    for kind 10, and bytes for kinds 9 and 23. ``enum_maps`` maps
    a global address (see ENUM_MAPS) to an EnumMap; a missing map
    or a missing key behaves like the binary's empty .bss map:
    the kind reports 0, i.e. (False, None).
    """
    _exact_int(kind, "kind", 1 << 512, -(1 << 512))
    if type(value) not in (int, float, bytes):
        raise ValueError("value must be an exact integer, float or bytes")
    if enum_maps is not None:
        _exact_dict(enum_maps, "enum_maps")
    if enum_maps is None:
        enum_maps = {}
    kind = _serializer_int(kind, "kind") & UINT32_MAX
    if not 0 <= kind <= KIND_MAX or kind in UNSUPPORTED_KINDS:
        return (False, None)
    if kind == 0:
        value = _serializer_int(value, "value") & 0xFF
        return (True, "true" if value != 0 else "false")
    if kind in (1, 2):
        return (True, int_to_string(value))
    if kind == 3:
        return (True, _decimal_i64(value))
    if kind in (4, 6):
        return (True, _decimal_u32(value))
    if kind == 5:
        value = _serializer_int(value, "value") & 0xFF
        return (True, int_to_string(value))
    if kind in (7, 8):
        return (True, _decimal_u64(value))
    if kind == 9:
        return (True, escape_copy(value).decode("latin-1"))
    if kind == 10:
        return (True, format_double(value))
    if kind in ENUM_MAPS:
        enum_map = enum_maps.get(ENUM_MAPS[kind])
        if enum_map is None:
            return (False, None)
        value = _serializer_int(value, "value") & (UINT32_MAX if kind == 14 else 0xFF)
        name = enum_map.lookup(value)
        if name is None:
            return (False, None)
        return (True, name)
    if kind == 23:
        return (True, hex_encode(value, 1).decode("latin-1"))
    return (False, None)
