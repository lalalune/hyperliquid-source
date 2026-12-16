"""Model of the node #115 hash body at 0x61c38a0.

This is the hash callee the merged packet
RE-001-hash-bucket-projection-115 cited by contract only: its
projection at 0x5f099b0 calls here (site 0x5f099e7) with
rdi = key pointer, rsi = key length, and uses the 64-bit result
to pick a table bucket. The RE-002 vendor census registers this
window as librocksdb-sys 0.11.0+8.1.1 `rocksdb::Hash64(const
char*, size_t)` (window id node115-vendor-61c38a0); this module
pins the body's own semantics, transcribed instruction by
instruction from 0x61c38a0..0x61c3bb9 (793 bytes), and neither
needs nor re-claims that identity.

Signature: (data rdi, len rsi) -> rax. There is no seed
register: every lane constant is baked in as an immediate, and
each immediate is a qword of the family's 192-byte secret table
at VA 0x97df00 (verified entry by entry; the offsets used are
listed per arm below). The body is not a leaf at the top level:
for lengths above 128 it leaves by tail jump and never returns
here, so this model covers lengths 0..128 exactly and exposes
the two delegation exits separately (delegation_target).

Length arms (dispatch order in the bytes: cmp 0x10, cmp 8,
cmp 0x80, then the stripe gates 0x20 / 0x40 / 0x60):

- len == 0: returns the constant 0x5342c3010fe1dd04, loaded
  before the zero test at 0x61c3aa6; no byte is read.
- len 1..3: combined = data[0] | data[len >> 1] << 8 |
  data[len - 1] << 16 | len << 24 (32-bit); result =
  avalanche((combined ^ 0x396cfeb8) * PRIME64_1), where
  0x396cfeb8 is the low 32 bits of secret qword 0.
- len 4..8: input = rd32(data) | rd32(data + len - 4) << 32;
  h = input ^ SECRET[0]; h ^= h >> 51; h *= 0x9e3779b1 (the
  32-bit prime zero-extended, a full 64-bit imul); h += len;
  h ^= h >> 47; result = avalanche(h * PRIME64_2).
- len 9..16: lo = SECRET[0] ^ rd64(data), hi = SECRET[8] ^
  rd64(data + len - 8); result = avalanche(lo + len + hi +
  fold(lo, hi)).
- len 17..128: acc = len * PRIME64_1, plus lane-pair folds.
  Every length in this band adds the first pair (data + 0,
  secret 0) and the last pair (data + len - 16, secret 16).
  Longer lengths add stripe pairs in execution order, each
  pair read at a fixed or end-relative data offset with the
  secret offset in parentheses:
    len >= 33: (data + 16, secret 32), (data + len - 32,
      secret 48)
    len >= 65: (data + 32, secret 64), (data + len - 48,
      secret 80)
    len >= 97: (data + 48, secret 96), (data + len - 64,
      secret 112)
  result = avalanche(acc + all folds).

fold(x, y) = lo(x*y) ^ hi(x*y) of the 128-bit product.
avalanche(x): y = x ^ (x >> 37); y *= 0x165667b19e3779f9;
result = y ^ (y >> 32). All arithmetic mod 2^64.

Delegation (by contract only, not modelled here):
- len 129..240: at 0x61c3a95 edx is zeroed and the body tail-
  jumps at 0x61c3a97 to the delegate at 0x61c3230 (packet
  RE-001-hash-delegate-c3230-115, PR #3489), which takes
  (data, len, seed) — so this entry always passes seed 0.
- len >= 241: at 0x61c3b50 the body tail-jumps to the seedless
  long body at 0x61c2890 (cited by contract in packet
  RE-001-hash-long-seed-61c2cb0-115, PR #3510), with (data,
  len) unchanged.

Side effects: none. The body writes nothing; its only stack
traffic is the push/pop of r15, r14, r12 on the 17..128 arms
(all restored before ret); callee-saved registers are
preserved. Every read stays inside [data, data+len): the
arm read windows are [0,8k) union [len-8k, len) sized by the
band, and the empty input reads nothing.
"""

MASK = (1 << 64) - 1
MASK32 = (1 << 32) - 1
PRIME64_1 = 0x9E3779B185EBCA87
PRIME64_2 = 0xC2B2AE3D27D4EB4F
PRIME64_3 = 0x165667B19E3779F9
PRIME32_1 = 0x9E3779B1

LEN0_RESULT = 0x5342C3010FE1DD04

# The 192-byte secret table at VA 0x97df00 in .rodata (the same
# table the sibling hash bodies cite). Only the qwords this
# body bakes in as immediates are used, at the offsets the
# instructions name; the full table is kept so the test can
# pin the correspondence.
SECRET = bytes.fromhex(
    "b8fe6c3923a44bbe7c01812cf721ad1cded46de9839097db7240a4a4"
    "b7b3671fcb79e64eccc0e578825ad07dccff7221b8084674f743248e"
    "e03590e6813a264c3c2852bb91c300cb88d0658b1b532ea371644897"
    "a20df94e3819ef46a9deacd8a8fa763fe39c343ff9dcbbc7c70b4f1d"
    "8a51e04bcdb45931c89f7ec9d9787364eac5ac8334d3ebc3c581a0ff"
    "fa1363eb170ddd51b7f0da49d316552629d4689e2b16be587d47a1f"
    "c8ff8b8d17ad031ce45cb3a8f95160428afd7fbcabb4b407e"
)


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
    _exact_int(LEN0_RESULT, "len0 result", 1 << 512, -(1 << 512))
    _exact_int(MASK, "mask", 1 << 512, -(1 << 512))
    _exact_int(MASK32, "mask32", 1 << 512, -(1 << 512))
    _exact_int(PRIME32_1, "prime32 1", 1 << 512, -(1 << 512))
    _exact_int(PRIME64_1, "prime64 1", 1 << 512, -(1 << 512))
    _exact_int(PRIME64_2, "prime64 2", 1 << 512, -(1 << 512))
    _exact_int(PRIME64_3, "prime64 3", 1 << 512, -(1 << 512))
    _exact_bytes(SECRET, "secret")

def _rd64(buf, off):
    if type(buf) not in (bytes, bytearray, memoryview):
        raise ValueError("buf must be an exact bytes-like buffer")
    _exact_int(off, "off", 1 << 512, -(1 << 512))
    return int.from_bytes(buf[off:off + 8], "little")


def _rd32(buf, off):
    if type(buf) not in (bytes, bytearray, memoryview):
        raise ValueError("buf must be an exact bytes-like buffer")
    _exact_int(off, "off", 1 << 512, -(1 << 512))
    return int.from_bytes(buf[off:off + 4], "little")


def _sq(off):
    _exact_int(off, "off", 1 << 512, -(1 << 512))
    return _rd64(SECRET, off)


def _fold(x, y):
    _exact_int(x, "x", 1 << 512, -(1 << 512))
    _exact_int(y, "y", 1 << 512, -(1 << 512))
    p = (x & MASK) * (y & MASK)
    return ((p & MASK) ^ (p >> 64)) & MASK


def _pair(data, data_off, sec_first, sec_second=None):
    if type(data) not in (bytes, bytearray, memoryview):
        raise ValueError("data must be an exact bytes-like buffer")
    _exact_int(data_off, "data_off", 1 << 512, -(1 << 512))
    _exact_int(sec_first, "sec_first", 1 << 512, -(1 << 512))
    if sec_second is not None:
        _exact_int(sec_second, "sec_second", 1 << 512, -(1 << 512))
    if sec_second is None:
        sec_second = sec_first + 8
    x = _sq(sec_first) ^ _rd64(data, data_off)
    y = _sq(sec_second) ^ _rd64(data, data_off + 8)
    return _fold(x, y)


def _avalanche(x):
    _exact_int(x, "x", 1 << 512, -(1 << 512))
    x &= MASK
    x ^= x >> 37
    x = (x * PRIME64_3) & MASK
    x ^= x >> 32
    return x & MASK


def delegation_target(length):
    """The tail-jump exit for lengths this body does not finish.

    Returns (target, seed_register) for len >= 129, else None.
    seed_register is the rdx value at the jump: the 129..240
    exit zeroes it; the 241+ exit never writes rdx in this
    body, so it forwards whatever the caller held (the model
    reports None for "untouched").
    """
    _exact_int(length, "length", 1 << 512, -(1 << 512))
    # The length arrives in rsi: read it as an exact qword, so a
    # wide spelling wraps (2**64 + 129 delegates like 129) and a
    # bool/float length cannot alias a native size_t.
    if type(length) is not int:
        raise ValueError("length must be an exact integer")
    length &= MASK
    if length > 0xF0:
        return (0x61C2890, None)
    if length > 0x80:
        return (0x61C3230, 0)
    return None


def hash64(data):
    """Hash `data` (0..128 bytes) with the body at 0x61c38a0."""
    if type(data) not in (bytes, bytearray, memoryview):
        raise TypeError("data must be a bytes-like buffer")
    _exact_tables()
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError("data must be a bytes-like buffer")
    data = bytes(data)
    n = len(data)
    if n > 0x80:
        raise ValueError(
            "lengths >= 129 leave by tail jump; see delegation_target")
    if n == 0:
        return LEN0_RESULT
    if n <= 3:
        combined = (data[0] | (data[n >> 1] << 8)
                    | (data[n - 1] << 16) | (n << 24)) & MASK32
        # the xor immediate at 0x61c3ae6 is 0x396cfeb8, the low
        # 32 bits of secret qword 0
        keyed = combined ^ 0x396CFEB8
        return _avalanche((keyed * PRIME64_1) & MASK)
    if n <= 8:
        inp = _rd32(data, 0) | (_rd32(data, n - 4) << 32)
        h = inp ^ _sq(0)
        h ^= h >> 51
        h = (h * PRIME32_1) & MASK
        h = (h + n) & MASK
        h ^= h >> 47
        return _avalanche((h * PRIME64_2) & MASK)
    if n <= 16:
        lo = _sq(0) ^ _rd64(data, 0)
        hi = _sq(8) ^ _rd64(data, n - 8)
        acc = (lo + n + hi + _fold(lo, hi)) & MASK
        return _avalanche(acc)
    acc = (n * PRIME64_1) & MASK
    if n >= 97:
        acc = (acc + _pair(data, 48, 96)
               + _pair(data, n - 64, 112)) & MASK
    if n >= 65:
        acc = (acc + _pair(data, 32, 64)
               + _pair(data, n - 48, 80)) & MASK
    if n >= 33:
        acc = (acc + _pair(data, 16, 32)
               + _pair(data, n - 32, 48)) & MASK
    acc = (acc + _pair(data, 0, 0)
           + _pair(data, n - 16, 16)) & MASK
    return _avalanche(acc)
