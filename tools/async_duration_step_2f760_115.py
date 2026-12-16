"""Model of node #115 routine 0x5a2f760: one step of an async
value whose pending arm converts an f64 number of seconds into a
Duration-shaped value and asks a predicate about it.

The object the routine operates on (rdi) is laid out as:
  +0x00  f64 seconds input
  +0x08  a 0x70-byte value slot (built on the tag-0 arm)
  +0x78  tag byte: 0 = fresh, 1 = completed, 2 = panicking,
         3 = value ready

Behaviour, following the binary instruction by instruction:

* Tag 0: convert the f64 at +0x00 to (secs, nanos) with the exact
  integer algorithm transcribed in convert_f64_seconds (the same
  algorithm whose panic location record names
  library/core/src/time.rs line 962 column 23; negative inputs take
  the error-kind-0 panic, NaNs and inputs at or above 2**64
  take the error-kind-1 panic, -0.0 converts to (0, 0)). Then
  call the constructor at 0x5cf2150 with (out, secs, nanos,
  &location base/src/lu.rs:75:5), copy the 0x70-byte value into
  +0x08..+0x78, and continue at the predicate step.
* Tag 3: enter the predicate step directly; nothing is converted
  or constructed.
* Predicate step: call 0x5cf2d30 with (obj+0x08, second argument).
  - True: store tag 3 and return the predicate's byte (nonzero).
  - False: decrement the counter behind the pointer at obj+0x10
    (lock decq); only if it reaches zero, call the destructor the
    value's first byte selects (byte 0 -> 0x5ce86d0, nonzero ->
    0x5ce8da0, both with rdi = obj+0x10). Then call the release
    routine 0x5a52490 on obj+0x18, store tag 1 and return 0.
* Tag 1: call the non-returning completion guard 0x1681e60 with
  the static record at 0x64b81c0 (base/src/lu.rs:74:57); it panics
  with "`async fn` resumed after completion".
* Tag 2: call the non-returning panicking guard 0x1681e80 with the
  same record; it panics with "`async fn` resumed after
  panicking". (The completion-guard call follows in the byte
  stream and is unreachable when the first guard does not return.)
* Unwind pads write tag 2 before resuming; one pad first drops the
  value at obj+0x08 through 0x5a423a0, another first releases
  obj+0x18 through 0x5a52490.

Callee bodies (0x5cf2150, 0x5cf2d30, 0x5ce86d0, 0x5ce8da0,
0x5a52490, 0x5a423a0, 0x1680cab) are not modelled; the step model
records their invocations, in order, as effect tuples so tests can
pin the sequence. The model raises on inputs the binary cannot
express (non-integer bit patterns, tag bytes outside
0..3 for the step entry); those guards are model safety
properties, not binary claims. The decoded LSDA assigns a separate
cleanup to predicate and destructor failures. Both guard calls are
outside the protected ranges.
"""

import struct

_MASK64 = (1 << 64) - 1
_NANOS_PER_SEC = 1_000_000_000

CONSTRUCTOR = 0x5CF2150
PREDICATE = 0x5CF2D30
DESTRUCTOR_FOR_FLAG_ZERO = 0x5CE86D0
DESTRUCTOR_FOR_FLAG_NONZERO = 0x5CE8DA0
RELEASE = 0x5A52490

CONVERSION_MESSAGES = {
    0: "cannot convert float seconds to Duration: value is negative",
    1: "cannot convert float seconds to Duration: value is either too big or NaN",
}

GUARD_MESSAGES = {
    1: "`async fn` resumed after completion",
    2: "`async fn` resumed after panicking",
}


class ConversionPanic(Exception):
    """The conversion arm's non-returning panic; kind is the
    error-kind byte (0 = negative, 1 = too large or NaN) whose
    Display text is CONVERSION_MESSAGES[kind]."""

    def __init__(self, kind):
        _exact_int(kind, "kind", 1 << 512, -(1 << 512))
        super().__init__(CONVERSION_MESSAGES[kind])
        self.kind = kind
        self.message = CONVERSION_MESSAGES[kind]


class GuardPanic(Exception):
    """A resume guard's non-returning panic for tags 1 and 2."""

    def __init__(self, tag):
        _exact_int(tag, "tag", 1 << 512, -(1 << 512))
        super().__init__(GUARD_MESSAGES[tag])
        self.tag = tag
        self.message = GUARD_MESSAGES[tag]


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
    _exact_int(CONSTRUCTOR, "constructor", 1 << 512, -(1 << 512))
    _exact_dict(CONVERSION_MESSAGES, "conversion messages")
    _exact_pinned(CONVERSION_MESSAGES, "conversion messages")
    _exact_int(DESTRUCTOR_FOR_FLAG_NONZERO, "destructor for flag nonzero", 1 << 512, -(1 << 512))
    _exact_int(DESTRUCTOR_FOR_FLAG_ZERO, "destructor for flag zero", 1 << 512, -(1 << 512))
    _exact_dict(GUARD_MESSAGES, "guard messages")
    _exact_pinned(GUARD_MESSAGES, "guard messages")
    _exact_int(PREDICATE, "predicate", 1 << 512, -(1 << 512))
    _exact_int(RELEASE, "release", 1 << 512, -(1 << 512))
    _exact_int(_MASK64, " mask64", 1 << 512, -(1 << 512))
    _exact_int(_NANOS_PER_SEC, " nanos per sec", 1 << 512, -(1 << 512))

def _check_bits(bits):
    if type(bits) is not int:
        raise TypeError("bits must be an exact integer")
    if isinstance(bits, bool) or not isinstance(bits, int):
        raise TypeError("bits must be an int")
    # The f64 at +0x00 is one qword: read its bit pattern at
    # native 64-bit width.
    return bits & _MASK64


def convert_f64_seconds(bits):
    """Convert the f64 whose IEEE-754 bits are ``bits`` to a
    (secs, nanos) pair, transcribing the binary's integer
    algorithm band by band. Raises ConversionPanic for the two
    panic arms."""
    if type(bits) is not int:
        raise TypeError("bits must be an exact integer")
    _exact_tables()
    bits = _check_bits(bits)
    value = struct.unpack("<d", struct.pack("<Q", bits))[0]
    # UCOMISD sets CF and ZF on unordered input. JA requires both
    # clear, so a NaN reaches the exponent test with its original bits.
    if 0.0 > value:
        raise ConversionPanic(0)
    exponent = (bits >> 52) & 0x7FF
    if exponent < 0x3E0:
        # value < 2**-31 (including +0.0, -0.0 and subnormals)
        return (0, 0)
    mantissa = (bits & 0xFFFFFFFFFFFFF) + 0xFFFFFFFFFFFFF + 1
    if exponent >= 0x43F:
        # value >= 2**64, +inf or NaN
        raise ConversionPanic(1)
    if exponent >= 0x433:
        # 2**52 <= value < 2**64: already an integer
        shift = ((exponent & 0xFF) + 0xCD) & 0xFF
        return ((mantissa << (shift & 63)) & _MASK64, 0)
    if exponent >= 0x3FF:
        # 1 <= value < 2**52
        exponent_delta = (exponent - 0x3FF) & 0xFFFFFFFF
        low_byte = (0x33 - (exponent & 0xFF)) & 0xFF
        secs = mantissa >> (low_byte & 63)
        rax = (bits << (exponent_delta & 63)) & _MASK64
        rax &= 0xFFFFFFFFFFFFF
        product = rax * _NANOS_PER_SEC
        rax_lo = product & _MASK64
        high = product >> 64
        nanos = ((rax_lo >> 52)
                 | (((high & 0xFFFFFFFF) << 12) & 0xFFFFFFFF)) & 0xFFFFFFFF
        round_bit = 0
        if (rax_lo >> 51) & 1:
            masked = rax_lo & 0x000FFFFFFFFFFE00
            flag = 1 if masked != 0x8000000000000 else 0
            flag |= nanos & 0xFF
            round_bit = flag & 1
        nanos = (nanos + round_bit) & 0xFFFFFFFF
        carry = 0
        if nanos == _NANOS_PER_SEC:
            carry, nanos = 1, 0
        return (secs + carry, nanos)
    # 2**-31 <= value < 1
    cl = ((exponent & 0xFF) + 0x2D) & 0xFF
    count = cl & 63
    high = (mantissa >> (64 - count)) if count else 0
    low = (mantissa << count) & _MASK64
    if cl & 0x40:
        high, low = low, 0
    product = low * _NANOS_PER_SEC
    rax_lo = product & _MASK64
    combined = ((product >> 64) + ((high * _NANOS_PER_SEC) & _MASK64)) & _MASK64
    nanos_candidate = combined >> 32
    round_bit = 0
    if combined & 0x80000000:
        masked = rax_lo & 0xFFFFFFFFFFFFFE00
        merged = ((0x80000000 ^ (combined & 0xFFFFFFFF)) | masked) & _MASK64
        flag = 1 if merged != 0 else 0
        flag |= nanos_candidate & 0xFF
        round_bit = flag & 1
    nanos = ((nanos_candidate & 0xFFFFFFFF) + round_bit) & 0xFFFFFFFF
    secs = 0
    if nanos == _NANOS_PER_SEC:
        secs, nanos = 1, 0
    return (secs, nanos)


def _byte(value, field):
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    _exact_str(field, "field")
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{field} must be an integer byte")
    return value & 0xFF


def _tag(value):
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    tag = _byte(value, "tag")
    if tag > 3:
        raise ValueError("tag outside the modelled 0..3 range")
    return tag


class CleanupPanic(Exception):
    """A second failure during cleanup reaches 0x1680cab."""


class StepObject:
    """Tag at +0x78, f64 at +0x00 and destructor selector at +0x08."""

    def __init__(self, tag, f64_bits=0, value_flag=0):
        _exact_int(tag, "tag", 1 << 512, -(1 << 512))
        if type(f64_bits) is not int:
            raise TypeError("f64_bits must be an exact integer")
        _exact_int(value_flag, "value_flag", 1 << 512, -(1 << 512))
        self.tag = _tag(tag)
        self.f64_bits = _check_bits(f64_bits)
        self.value_flag = _byte(value_flag, "value flag")


def step(obj, predicate_result, counter_reaches_zero=True,
         constructed_flag=0, *, on_call=None):
    """Run one step, returning the predicate result and ordered effects.

    The supplied predicate and counter outcomes stand in for the external
    calls and atomic decrement. The optional on_call callback receives
    each call tuple and may raise to exercise its landing pad.
    """
    _exact_obj(obj, "obj")
    _exact_bool(predicate_result, "predicate_result")
    _exact_bool(counter_reaches_zero, "counter_reaches_zero")
    if on_call is not None:
        if not callable(on_call):
            raise ValueError("on_call must be callable")
    _exact_tables()
    tag = _tag(obj.tag)
    if tag in (1, 2):
        raise GuardPanic(tag)
    effects = []

    def call(event, cleanup=None):
        effects.append(event)
        if on_call is None:
            return
        try:
            on_call(event)
        except Exception:
            if cleanup is not None:
                try:
                    on_call(cleanup)
                except Exception as second:
                    # The action-1 pads enter the non-returning helper
                    # before either unwind tag store.
                    raise CleanupPanic(0x1680CAB) from second
            unwind_poisons_tag(obj)
            raise

    if tag == 0:
        try:
            secs, nanos = convert_f64_seconds(obj.f64_bits)
        except ConversionPanic:
            unwind_poisons_tag(obj)
            raise
        call(("construct", CONSTRUCTOR, secs, nanos))
        obj.value_flag = _byte(constructed_flag, "constructed flag")
    call(("predicate", PREDICATE), ("drop", 0x5A423A0))
    if predicate_result:
        obj.tag = 3
        return (True, effects)
    selector = _byte(obj.value_flag, "value flag")
    effects.append(("decq",))
    if counter_reaches_zero:
        destructor = DESTRUCTOR_FOR_FLAG_NONZERO if selector else DESTRUCTOR_FOR_FLAG_ZERO
        call(("destroy", destructor), ("release", RELEASE))
    call(("release", RELEASE))
    obj.tag = 1
    return (False, effects)


def unwind_poisons_tag(obj):
    """The landing pads' common literal effect: the tag byte is
    overwritten with 2 before the unwind resumes."""
    _exact_obj(obj, "obj")
    obj.tag = 2
    return obj.tag
