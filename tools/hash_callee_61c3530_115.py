"""Python model of node #115 hash callee (0x61c3530).

RE-001 work item RE-001-hash-callee-61c3530-115. The model follows
the window's observed behavior, not a source spelling: the exact
source name of the function is inference; the mechanics below are
the window's.

Observed arguments
------------------
data (rdi): pointer to the input bytes; read but never written.
length (rsi): the input length in bytes.
seed (rdx): a 64-bit seed folded into every lane constant.
Returns (rax): the 64-bit hash.

Behavior (one function, end to end)
-----------------------------------
All arithmetic is modulo 2**64. rd64/rd32 are little-endian loads.
fold(x, y) is the 128-bit multiply fold (x*y low) ^ (x*y high).
Every lane is a pair ((K1 + seed) ^ rd64(first), (K2 - seed) ^
rd64(second)) whose contribution is fold(x, y). The final mix is
final_mix(x): y = x ^ (x >> 37); y = y * P3; y ^ (y >> 32), with
P3 = 0x165667b19e3779f9.

- length 0: fold(C_A + seed, P2). The data pointer is never
  dereferenced on this arm.
- length 1..3: v = data[0] | data[length >> 1] << 8 |
  data[length - 1] << 16 | length << 24 (a 32-bit value);
  return final_mix((v ^ (seed + 0x396cfeb8)) * P1).
- length 4..8: w = rd32(data) | rd32(data + length - 4) << 32;
  w ^= C_A + seed; u = w ^ (w >> 51); u = u * 0x9e3779b1 + length;
  u ^= u >> 47; return final_mix(u * P2).
- length 9..16: A = (C_A + seed) ^ rd64(data),
  B = (C_B - seed) ^ rd64(data + length - 8);
  return final_mix(A + length + B + fold(A, B)).
- length 17..128: acc = P1 * length, plus one 32-byte block sum
  per length band, plus the final two-lane sum:
    band 97..128 adds block D (lanes at data+48 and data+length-64),
    band 65..128 adds block A (lanes at data+32 and data+length-48),
    band 33..128 adds block B (lanes at data+16 and data+length-32),
    every band adds the final lanes (data+0 and data+length-16).
  Each block sum is fold(pair1) + fold(pair2); the result is
  final_mix(acc + fold(final pair1) + fold(final pair2)).
- length 129..240: the window tail-jumps to 0x61c3230 with the
  same (data, length, seed) registers; length 241 and above
  tail-jumps to 0x61c2cb0. Those two bodies are cited by contract
  only in the packet, so this model raises DelegatedHash for them
  instead of inventing semantics.

Constants: P1/P2/P3 are 0x9e3779b185ebca87 / 0xc2b2ae3d27d4eb4f /
0x165667b19e3779f9 (three of the four xxHash64 primes, which are
also the first three entries of the wyhash family's default
secret); C_A/C_B and the eight block-lane constants are pinned as
observed in the window (see the packet records.json).
"""

MASK64 = (1 << 64) - 1

P1 = 0x9E3779B185EBCA87
P2 = 0xC2B2AE3D27D4EB4F
P3 = 0x165667B19E3779F9

C_A = 0xBE4BA423396CFEB8
C_B = 0x1CAD21F72C81017C

# Block lane constants: (first-lane K1, second-lane K2) per pair.
BLOCK_D_PAIRS = (
    (0x3F349CE33F76FAA8, 0x1D4F0BC7C7BBDCF9),
    (0x3159B4CD4BE0518A, 0x647378D9C97E9FC8),
)
BLOCK_A_PAIRS = (
    (0xCB00C391BB52283C, 0xA32E531B8B65D088),
    (0x4EF90DA297486471, 0xD8ACDEA946EF1938),
)
BLOCK_B_PAIRS = (
    (0x78E5C0CC4EE679CB, 0x2172FFCC7DD05A82),
    (0x8E2443F7744608B8, 0x4C263A81E69035E0),
)
FINAL_PAIR2 = (0xDB979083E96DD4DE, 0x1F67B3B7A4A44072)

DELEGATE_MID = 0x61C3230   # lengths 129..240
DELEGATE_LONG = 0x61C2CB0  # lengths 241+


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
    _exact_tuple(BLOCK_A_PAIRS, "block a pairs")
    _exact_pinned(BLOCK_A_PAIRS, "block a pairs")
    _exact_tuple(BLOCK_B_PAIRS, "block b pairs")
    _exact_pinned(BLOCK_B_PAIRS, "block b pairs")
    _exact_tuple(BLOCK_D_PAIRS, "block d pairs")
    _exact_pinned(BLOCK_D_PAIRS, "block d pairs")
    _exact_int(C_A, "c a", 1 << 512, -(1 << 512))
    _exact_int(C_B, "c b", 1 << 512, -(1 << 512))
    _exact_int(DELEGATE_LONG, "delegate long", 1 << 512, -(1 << 512))
    _exact_int(DELEGATE_MID, "delegate mid", 1 << 512, -(1 << 512))
    _exact_tuple(FINAL_PAIR2, "final pair2")
    _exact_pinned(FINAL_PAIR2, "final pair2")
    _exact_int(MASK64, "mask64", 1 << 512, -(1 << 512))
    _exact_int(P1, "p1", 1 << 512, -(1 << 512))
    _exact_int(P2, "p2", 1 << 512, -(1 << 512))
    _exact_int(P3, "p3", 1 << 512, -(1 << 512))

def _exact(value, name):
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    _exact_str(name, "name")
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value

def _bytes_like(value, name):
    if type(value) not in (bytes, bytearray, memoryview):
        raise ValueError("value must be an exact byte buffer")
    _exact_str(name, "name")
    if not isinstance(value, (bytes, bytearray, memoryview)):
        raise ValueError("%s must be a bytes-like buffer" % name)
    return bytes(value)


class DelegatedHash(Exception):
    """Raised for lengths the window hands off by tail jump."""

    def __init__(self, length, target):
        _exact_int(length, "length", 1 << 512, -(1 << 512))
        if target is not None:
            _exact_int(target, "target", 1 << 512, -(1 << 512))
        super().__init__(
            "length %d delegates to 0x%x" % (length, target))
        self.length = length
        self.target = target


def _rd64(data, off):
    if type(data) not in (bytes, bytearray, memoryview):
        raise ValueError("data must be an exact bytes-like buffer")
    _exact_int(off, "off", 1 << 512, -(1 << 512))
    return int.from_bytes(data[off:off + 8], "little")


def _rd32(data, off):
    if type(data) not in (bytes, bytearray, memoryview):
        raise ValueError("data must be an exact bytes-like buffer")
    _exact_int(off, "off", 1 << 512, -(1 << 512))
    return int.from_bytes(data[off:off + 4], "little")


def _fold(x, y):
    _exact_int(x, "x", 1 << 512, -(1 << 512))
    _exact_int(y, "y", 1 << 512, -(1 << 512))
    p = (x & MASK64) * (y & MASK64)
    return (p & MASK64) ^ (p >> 64)


def _pair(data, off_first, off_second, k1, k2, seed):
    if type(data) not in (bytes, bytearray, memoryview):
        raise ValueError("data must be an exact bytes-like buffer")
    _exact_int(off_first, "off_first", 1 << 512, -(1 << 512))
    _exact_int(off_second, "off_second", 1 << 512, -(1 << 512))
    _exact_int(k1, "k1", 1 << 512, -(1 << 512))
    _exact_int(k2, "k2", 1 << 512, -(1 << 512))
    _exact_int(seed, "seed", 1 << 512, -(1 << 512))
    x = ((k1 + seed) & MASK64) ^ _rd64(data, off_first)
    y = ((k2 - seed) & MASK64) ^ _rd64(data, off_second)
    return _fold(x, y)


def _final_mix(x):
    _exact_int(x, "x", 1 << 512, -(1 << 512))
    y = (x & MASK64) ^ ((x & MASK64) >> 37)
    y = (y * P3) & MASK64
    return y ^ (y >> 32)


def delegate_target(length):
    """The tail-jump target for a length, or None if in-window."""
    _exact_int(length, "length", 1 << 512, -(1 << 512))
    length = _exact(length, "length")
    if 129 <= length <= 240:
        return DELEGATE_MID
    if length > 240:
        return DELEGATE_LONG
    return None


def hash_callee(data, seed):
    """The 0x61c3530 hash of `data` (bytes) under `seed`.

    Defined for lengths 0..128 (the window's own paths). For
    length 129 and above raises DelegatedHash carrying the
    tail-jump target the window uses.
    """
    if type(data) not in (bytes, bytearray, memoryview):
        raise ValueError("data must be an exact bytes-like buffer")
    _exact_int(seed, "seed", 1 << 512, -(1 << 512))
    _exact_tables()
    data = _bytes_like(data, "data")
    seed = _exact(seed, "seed") & MASK64
    n = len(data)
    target = delegate_target(n)
    if target is not None:
        raise DelegatedHash(n, target)
    if n == 0:
        return _fold((C_A + seed) & MASK64, P2)
    if n <= 3:
        v = (data[0] | (data[n >> 1] << 8) | (data[n - 1] << 16)
             | (n << 24))
        u = ((v ^ ((seed + 0x396CFEB8) & MASK64)) * P1) & MASK64
        return _final_mix(u)
    if n <= 8:
        w = _rd32(data, 0) | (_rd32(data, n - 4) << 32)
        w ^= (C_A + seed) & MASK64
        u = w ^ (w >> 51)
        u = (u * 0x9E3779B1 + n) & MASK64
        u ^= u >> 47
        return _final_mix((u * P2) & MASK64)
    if n <= 16:
        a = ((C_A + seed) & MASK64) ^ _rd64(data, 0)
        b = ((C_B - seed) & MASK64) ^ _rd64(data, n - 8)
        t = (a + n + b + _fold(a, b)) & MASK64
        return _final_mix(t)
    acc = (P1 * n) & MASK64
    if n > 96:
        (k1, k2), (k3, k4) = BLOCK_D_PAIRS
        acc = (acc + _pair(data, 48, 56, k1, k2, seed)
               + _pair(data, n - 64, n - 56, k3, k4, seed)) & MASK64
    if n > 64:
        (k1, k2), (k3, k4) = BLOCK_A_PAIRS
        acc = (acc + _pair(data, 32, 40, k1, k2, seed)
               + _pair(data, n - 48, n - 40, k3, k4, seed)) & MASK64
    if n > 32:
        (k1, k2), (k3, k4) = BLOCK_B_PAIRS
        acc = (acc + _pair(data, 16, 24, k1, k2, seed)
               + _pair(data, n - 32, n - 24, k3, k4, seed)) & MASK64
    total = (acc + _pair(data, 0, 8, C_A, C_B, seed)
             + _pair(data, n - 16, n - 8, FINAL_PAIR2[0],
                     FINAL_PAIR2[1], seed)) & MASK64
    return _final_mix(total)
