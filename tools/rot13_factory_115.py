"""Model of node #115's ROT13BlockCipher ':'-split factory 0x5ff7120.

Bound to work/hl-node-115.bin
(sha256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).

The factory builds a 0x28-byte rocksdb::(anonymous)::ROT13BlockCipher
(vtable 0x64cfea0) and registers one option group, "ROT13BlockCipherOptions",
with the static OptionTypeInfo map 0x65052c0. The group's options base is
the object's +0x20 field: the block size N (a size_t). The map holds exactly
one entry, "block_size": type 22, verification 1, flags 0x400, field offset 0,
so the configurable field is the +0x20 qword itself.

Spec format: "<anything>:<N>" or "<anything>" (no colon).
  * With a colon, N is the suffix parsed by 0x61d1540: __isoc23_strtoull
    base 10 (leading ASCII whitespace and an optional sign are consumed, a
    leading '-' wraps modulo 2**64, no digits raises, magnitude overflow
    raises OverflowError), then a single trailing-character dispatch -- a
    K/M/G/T letter (either case) shifts the u64 left by 10/20/30/40, any
    other trailing character and anything after it is ignored. The prefix
    before the colon is never read.
  * Without a colon, N defaults to 32 (0x20).
The transform (vtable slots 20/21) adds 13 (mod 256) to each of the first N
bytes of the buffer -- byte-wise, with no alphabet check and no wraparound
at 'z', so it is not letter-ROT13 and not self-inverse: a second pass adds
13 again. Slots 20 and 21 have identical bodies.
"""

DEFAULT_BLOCK_SIZE = 32
MASK64 = (1 << 64) - 1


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
    _exact_int(DEFAULT_BLOCK_SIZE, "default block size", 1 << 512, -(1 << 512))
    _exact_int(GROUP_BASE_OFFSET, "group base offset", 1 << 512, -(1 << 512))
    _exact_int(GROUP_MAP, "group map", 1 << 512, -(1 << 512))
    _exact_str(GROUP_NAME, "group name")
    _exact_dict(MAP_ENTRIES, "map entries")
    _exact_pinned(MAP_ENTRIES, "map entries")
    _exact_int(MASK64, "mask64", 1 << 512, -(1 << 512))
    _exact_int(OBJECT_SIZE, "object size", 1 << 512, -(1 << 512))
    _exact_int(VTABLE, "vtable", 1 << 512, -(1 << 512))

def _qword(value):
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    if type(value) is not int:
        raise ValueError("block_size must be an integer")
    return value & MASK64


def _bytes_like(value):
    if type(value) not in (bytes, bytearray, memoryview):
        raise ValueError("value must be an exact bytes-like buffer")
    if not isinstance(value, (bytes, bytearray, memoryview)):
        raise ValueError("data must be a bytes-like buffer")
    # Convert first: len() on a multi-byte-format memoryview
    # counts elements, not the bytes the loop walks.
    return bytes(value)

GROUP_NAME = "ROT13BlockCipherOptions"
GROUP_MAP = 0x65052C0
GROUP_BASE_OFFSET = 0x20
OBJECT_SIZE = 0x28
VTABLE = 0x64CFEA0

MAP_ENTRIES = {
    "block_size": {"type": 22, "verification": 1, "flags": 0x400, "offset": 0},
}


class SpecError(ValueError):
    """The ':' suffix is not a usable block size (empty / non-numeric)."""


def parse_block_size(spec: str) -> int:
    """Return the block size N for a factory spec string.

    Mirrors 0x5ff7120: find(':'); no colon -> 32; otherwise stoul(suffix).
    """
    _exact_str(spec, "spec")
    _exact_tables()
    idx = spec.find(":")
    if idx < 0:
        return DEFAULT_BLOCK_SIZE
    suffix = spec[idx + 1:]
    # 0x61d1540 copies the suffix as a C string for strtoull, then reads
    # the trailing character from the original string at the consumed
    # index (0x61d1630..0x61d1657: jump table over 'G'..'t', shifts
    # 0x28/0x14/0x0a/0x1e, every other character returns the value as-is).
    cstr = suffix.split("\x00", 1)[0]
    i = 0
    while i < len(cstr) and cstr[i] in " \t\n\v\f\r":
        i += 1
    negative = False
    if i < len(cstr) and cstr[i] in "+-":
        negative = cstr[i] == "-"
        i += 1
    start = i
    while i < len(cstr) and cstr[i] in "0123456789":
        i += 1
    if i == start:
        raise SpecError(f"bad block size suffix: {suffix!r}")
    # strtoull consumes any digit run; int() refuses >4300 digits, so strip
    # leading zeros first and reject >20 significant digits as overflow
    # (2**64 - 1 has 20 digits) before converting.
    digits = cstr[start:i].lstrip("0") or "0"
    if len(digits) > 20:
        raise OverflowError(f"block size out of range: {suffix!r}")
    value = int(digits, 10)
    if value > 0xFFFFFFFFFFFFFFFF:
        raise OverflowError(f"block size out of range: {suffix!r}")
    if negative:
        value = (-value) & 0xFFFFFFFFFFFFFFFF
    if i < len(suffix):
        shift = {"K": 10, "k": 10, "M": 20, "m": 20,
                 "G": 30, "g": 30, "T": 40, "t": 40}.get(suffix[i])
        if shift is not None:
            value = (value << shift) & 0xFFFFFFFFFFFFFFFF
    return value


def rot13_block(data: bytes, block_size: int) -> bytes:
    """Add 13 (mod 256) to each of the first ``block_size`` bytes.

    Mirrors vtable slots 20/21 (0x5fef9b0 / 0x5fef9f0): a plain ``addb $0xd``
    loop over the first object+0x20 bytes, with no alphabet or bounds check
    in the binary. The model requires the buffer to hold ``block_size``
    bytes; the binary itself does not check.
    """
    if type(data) not in (bytes, bytearray, memoryview):
        raise ValueError("data must be an exact bytes-like buffer")
    _exact_int(block_size, "block_size", 1 << 512, -(1 << 512))
    # block_size is the size_t qword at object +0x20.
    block_size = _qword(block_size)
    data = _bytes_like(data)
    if len(data) < block_size:
        raise ValueError(
            f"buffer holds {len(data)} bytes, fewer than block_size {block_size}"
        )
    out = bytearray(data)
    for i in range(block_size):
        out[i] = (out[i] + 13) & 0xFF
    return bytes(out)


class Rot13BlockCipher:
    """The 0x28-byte object the factory 0x5ff7120 builds."""

    def __init__(self, block_size: int):
        _exact_int(block_size, "block_size", 1 << 512, -(1 << 512))
        self.vtable = VTABLE
        self.size = OBJECT_SIZE
        self.block_size = _qword(block_size)
        self.groups = [
            {
                "name": GROUP_NAME,
                "base_offset": GROUP_BASE_OFFSET,
                "map": GROUP_MAP,
                "entries": dict(MAP_ENTRIES),
            }
        ]

    def transform(self, data: bytes) -> bytes:
        if type(data) not in (bytes, bytearray, memoryview):
            raise ValueError("data must be an exact bytes-like buffer")
        return rot13_block(data, self.block_size)


def create_cipher(spec: str, out_slot):
    """Build the cipher for ``spec`` and replace ``out_slot[0]`` with it.

    Mirrors 0x5ff7120's replace: a previous object in the slot is destroyed
    via its vtable slot 1 first (modelled as dropping the reference).
    Returns the new cipher.
    """
    _exact_str(spec, "spec")
    _exact_list(out_slot, "out_slot")
    _exact_tables()
    cipher = Rot13BlockCipher(parse_block_size(spec))
    old = out_slot[0]
    out_slot[0] = cipher
    return cipher, old
