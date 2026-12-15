"""Model of node #115 routine 0x5a00fc0: the spot scale
round-up wrapper.

The routine takes (rdi = object, rsi = second argument,
edx = flag, xmm0 = an f64 value v, rcx = a u64 n) and returns a
u64. The object and the second argument are forwarded unchanged
to the spot scale selector at 0x5a01310 (pinned by the open
RE-001-spot-scale-select-1310-115 packet, PR #3320); everything
the wrapper itself computes is modelled here:

* Front: if the flag in edx is nonzero, v is negated (an xorpd
  against the -0.0 mask). The test is 32-bit (`test %edx,%edx`
  at 0x5a00fd0), so bits above bit 31 do not participate.
  n is converted to an f64 by the
  magic-number sequence transcribed in u64_to_f64_sim (two
  biased partial values, one subtracted bias each, one addsd:
  the correctly rounded conversion). The product
  (v + 1.0) * (f64)n is formed with one addsd and one mulsd.
* Round leaf: the product is passed to the leaf at 0x63efe40,
  reached only through slot 0x64e1890. The leaf is the
  add-copysign(0.49999999999999994)-then-truncate construction:
  round to the nearest integer, halves away from zero. It is
  transcribed instruction by instruction in round_leaf_sim and
  proven equal to the exact rational spec round_half_away.
* Reference: the rounded value is clamped below by 0.0 with a
  maxsd against +0.0 (NaN becomes 0.0), then put through the
  saturating f64-to-u64 cast sequence transcribed in
  reference_sim: a +inf input takes the zeroed-scratch path and
  yields a cast of 0.0, values at or above 2**64 saturate to
  u64::MAX, and a cast result of exactly 0 is raised to 1.
* Rounding: the reference is divided by the selector's scale
  (a 32-bit div when both operands fit in 32 bits, else a
  64-bit div; the quotient is the same). The flag selects the
  quotient or the quotient plus one (the increment saturating
  at u64::MAX). This second test is byte-width only: the flag
  was saved with `mov %edx,%ebx` at 0x5a00fc8 and is retested
  as `test %bl,%bl` at 0x5a010d9, so flag 0x100 negates v at
  the front but still takes the plain quotient here. The
  chosen count is
  multiplied back by the scale; a multiplication overflow
  saturates to u64::MAX, and a product of 0 is raised to 1.

All four call sites in the binary pass the constant 0.1 as v
(the f64 at 0x4593e0), so in practice the reference is
round(0.9 * n) or round(1.1 * n) clamped as above, and the
result snaps that reference down (flag == 0) or up (flag != 0)
to a multiple of the spot scale, never returning 0.

Native-width reads: n (rcx), the reference and the selector's
scale are u64 values, so raw inputs are read modulo 2**64 --
bits above bit 63 never participate, e.g. a raw n of
2**64 + 100 is n = 100 and a raw scale of 2**64 + 10 is 10
(a raw scale of exactly 2**64 is scale 0, the faulting case
below).

The selector's return value is an input of this model (its
body is another packet's question). The model raises on
inputs the binary cannot express through that callee (a scale
of 0 would fault the division; the pinned selector contract
returns at least 1); those guards are model safety properties,
not binary claims.
"""

import math
import struct

_MASK64 = (1 << 64) - 1
_SIGN = 0x8000000000000000
_ABS_MASK = 0x7FFFFFFFFFFFFFFF

SELECTOR = 0x5A01310
ROUND_LEAF = 0x63EFE40
ROUND_SLOT = 0x64E1890

_TWO64 = 18446744073709551616.0          # 2**64 as an f64
_TWO64_MINUS_2048 = 18446744073709549568.0  # largest f64 below 2**64
_TWO63 = 9223372036854775808.0           # 2**63 as an f64
_INT_INDEFINITE = 0x8000000000000000     # cvttsd2si failure pattern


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
    _exact_int(ROUND_LEAF, "round leaf", 1 << 512, -(1 << 512))
    _exact_int(ROUND_SLOT, "round slot", 1 << 512, -(1 << 512))
    _exact_int(SELECTOR, "selector", 1 << 512, -(1 << 512))
    _exact_int(_ABS_MASK, " abs mask", 1 << 512, -(1 << 512))
    _exact_int(_INT_INDEFINITE, " int indefinite", 1 << 512, -(1 << 512))
    _exact_int(_MASK64, " mask64", 1 << 512, -(1 << 512))
    _exact_int(_SIGN, " sign", 1 << 512, -(1 << 512))
    _exact_float(_TWO63, " two63")
    _exact_float(_TWO64, " two64")
    _exact_float(_TWO64_MINUS_2048, " two64 minus 2048")

def _bits(value):
    _exact_float(value, "value")
    return struct.unpack("<Q", struct.pack("<d", value))[0]


def _dbl(bits):
    _exact_int(bits, "bits", 1 << 512, -(1 << 512))
    return struct.unpack("<d", struct.pack("<Q", bits & _MASK64))[0]


def _u64(name, value):
    """Read a raw input at native u64 width (modulo 2**64)."""
    _exact_str(name, "name")
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError("%s must be an int" % name)
    return value & _MASK64


def u64_to_f64_sim(n):
    """Literal simulation of the wrapper's magic conversion:
    movq/punpckldq against the dwords at 0x451210 (0x43300000,
    0x45300000), subpd against the pair at 0x450170 (2**52,
    2**84), unpckhpd, addsd. Returns the f64 the sequence
    leaves in xmm2."""
    _exact_int(n, "n", 1 << 512, -(1 << 512))
    n = _u64("n", n)
    lo = _dbl(0x4330000000000000 | (n & 0xFFFFFFFF)) - _dbl(0x4330000000000000)
    hi = _dbl(0x4530000000000000 | (n >> 32)) - _dbl(0x4530000000000000)
    return hi + lo


def round_leaf_sim(x):
    """Literal simulation of the leaf at 0x63efe40: form
    s = x + copysign(0.49999999999999994, x), then, when the
    biased exponent of s is at most 0x432, clear the fraction
    bits of s below its binary point (a sign-only mask when
    |s| < 1) unless they are already clear."""
    _exact_float(x, "x")
    bits_in = _bits(x)
    t = _dbl((bits_in & _SIGN) | 0x3FDF_FFFF_FFFF_FFFF)
    s = x + t
    sb = _bits(s)
    exp = (sb >> 52) & 0x7FF
    if exp > 0x432:
        return s
    if exp >= 0x3FF:
        signed = 0xFFF0000000000000 - (1 << 64)  # as a signed value
        mask = (signed >> (exp - 0x3FF)) & _MASK64
    else:
        mask = _SIGN
    if sb & (~mask & _MASK64) == 0:
        return s
    return _dbl(sb & mask)


def round_half_away(x):
    """Exact spec of the leaf: round to the nearest integer,
    halves away from zero; NaN and the infinities return
    themselves; -0.0 and small negatives return -0.0."""
    _exact_float(x, "x")
    from fractions import Fraction
    if math.isnan(x) or math.isinf(x):
        return x
    mag = math.floor(abs(Fraction(x)) + Fraction(1, 2))
    result = float(mag)
    return math.copysign(result, x)


def _cvtt_bits(x):
    """The 64-bit pattern cvttsd2si produces for the f64 x:
    truncation toward zero, or the integer-indefinite pattern
    when x is NaN or outside the i64 range."""
    _exact_float(x, "x")
    if math.isnan(x):
        return _INT_INDEFINITE
    t = int(x)  # int() truncates toward zero
    if t >= (1 << 63) or t < -(1 << 63):
        return _INT_INDEFINITE
    return t & _MASK64


def reference_sim(rounded):
    """Literal simulation of the wrapper's post-round sequence:
    maxsd against +0.0, the +inf scratch path, the 2**64 clamp,
    the two-part cvttsd2si cast, the sign guard, the
    2**64-2048 saturation threshold, and the raise of a 0
    result to 1. Input is the leaf's return value."""
    _exact_float(rounded, "rounded")
    y = rounded if rounded > 0.0 else 0.0  # maxsd: NaN -> 0.0 too
    absbits = _bits(y) & _ABS_MASK
    if absbits > 0x7FEFFFFFFFFFFFFF:
        x2 = 0.0  # +inf: the jg path skips the clamp with xmm2 = 0
    elif y <= _TWO64:
        x2 = y
    else:
        x2 = _TWO64
    lo = _cvtt_bits(x2)
    hi = _cvtt_bits(x2 - _TWO63)
    sign_mask = _MASK64 if lo & _SIGN else 0  # sar by 63
    cand = lo | (hi & sign_mask)
    result = cand if x2 >= 0.0 else 0  # cmovae on ucomisd(x2, 0.0)
    if x2 > _TWO64_MINUS_2048:
        result = _MASK64  # cmovbe not taken: saturate
    if result == 0:
        result = 1  # cmp/adc: a zero reference is raised to 1
    return result


def reference_spec(rounded):
    """Closed form of reference_sim: NaN and non-positive
    values give 1 (through the 0 cast and its raise); +inf
    gives 1 (the scratch path casts 0.0); a finite value at or
    above 2**64 saturates to u64::MAX; any other value is its
    truncation toward zero, with 0 raised to 1."""
    _exact_float(rounded, "rounded")
    if math.isnan(rounded) or rounded <= 0.0:
        return 1
    if math.isinf(rounded):
        return 1
    if rounded >= _TWO64:
        return _MASK64
    result = int(rounded)
    return result if result != 0 else 1


def reference(flag, value, n):
    """The wrapper's reference integer: negate the value when
    the flag is nonzero, convert n, form (value + 1.0) * (f64)n,
    round it through the leaf, and put it through the cast
    sequence. `value` is the f64 input, `n` the u64 input."""
    _exact_int(flag, "flag", 1 << 512, -(1 << 512))
    if type(value) is not float:
        raise TypeError("value must be a float")
    _exact_int(n, "n", 1 << 512, -(1 << 512))
    if not isinstance(value, float):
        raise TypeError("value must be a float")
    n = _u64("n", n)
    # test %edx,%edx at 0x5a00fd0: only the low 32 bits count.
    v = _dbl(_bits(value) ^ _SIGN) if flag & 0xFFFFFFFF else value
    product = (v + 1.0) * u64_to_f64_sim(n)
    return reference_sim(round_leaf_sim(product))


def reference_closed(flag, value, n):
    """Closed form of reference(), with float(n) and
    round_half_away in place of the transcribed sequences."""
    _exact_int(flag, "flag", 1 << 512, -(1 << 512))
    if type(value) is not float:
        raise TypeError("value must be a float")
    _exact_int(n, "n", 1 << 512, -(1 << 512))
    if not isinstance(value, float):
        raise TypeError("value must be a float")
    n = _u64("n", n)
    v = -value if flag & 0xFFFFFFFF else value
    product = (v + 1.0) * float(n)
    return reference_spec(round_half_away(product))


def round_to_scale(ref, scale, flag):
    """The wrapper's final stage: divide the reference by the
    selector's scale, take the quotient (flag == 0) or the
    quotient plus one (flag != 0, saturating), multiply back
    by the scale with overflow saturation, and raise a 0
    product to 1."""
    _exact_int(ref, "ref", 1 << 512, -(1 << 512))
    _exact_int(scale, "scale", 1 << 512, -(1 << 512))
    _exact_int(flag, "flag", 1 << 512, -(1 << 512))
    ref = _u64("ref", ref)
    scale = _u64("scale", scale)
    if scale == 0:
        raise ValueError("scale 0 would fault the binary's division; "
                         "the pinned selector never returns it")
    q = ref // scale  # the 32-bit and 64-bit div paths agree
    nxt = q + 1
    if nxt > _MASK64:
        nxt = _MASK64  # inc wrapped to 0; the cmove restores -1
    # test %bl,%bl at 0x5a010d9: only the low byte counts here,
    # unlike the 32-bit front test.
    chosen = nxt if flag & 0xFF else q
    product = chosen * scale
    if product > _MASK64:
        product = _MASK64  # mul overflow: the result stays -1
    if product == 0:
        product = 1  # cmp/adc
    return product


def round_to_scale_spec(ref, scale, flag):
    """Closed form of round_to_scale()."""
    _exact_int(ref, "ref", 1 << 512, -(1 << 512))
    _exact_int(scale, "scale", 1 << 512, -(1 << 512))
    _exact_int(flag, "flag", 1 << 512, -(1 << 512))
    ref = _u64("ref", ref)
    scale = _u64("scale", scale)
    if scale == 0:
        raise ValueError("scale 0 would fault the binary's division; "
                         "the pinned selector never returns it")
    q, _rem = divmod(ref, scale)
    chosen = min(q + 1, _MASK64) if flag & 0xFF else q
    result = min(chosen * scale, _MASK64)
    return result if result != 0 else 1


def wrapper(value, n, flag, scale):
    """The whole routine: the reference from (value, n, flag),
    rounded to a multiple of the selector's scale. The object
    and second argument are not modelled; they only reach the
    selector, whose return value is `scale`."""
    _exact_float(value, "value")
    _exact_int(n, "n", 1 << 512, -(1 << 512))
    _exact_int(flag, "flag", 1 << 512, -(1 << 512))
    _exact_int(scale, "scale", 1 << 512, -(1 << 512))
    _exact_tables()
    return round_to_scale(reference(flag, value, n), scale, flag)


def wrapper_closed(value, n, flag, scale):
    """Closed form of wrapper()."""
    _exact_float(value, "value")
    _exact_int(n, "n", 1 << 512, -(1 << 512))
    _exact_int(flag, "flag", 1 << 512, -(1 << 512))
    _exact_int(scale, "scale", 1 << 512, -(1 << 512))
    _exact_tables()
    return round_to_scale_spec(reference_closed(flag, value, n), scale, flag)
