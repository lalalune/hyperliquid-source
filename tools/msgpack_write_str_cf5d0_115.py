"""Model of node #115 MessagePack string writer 0x57cf5d0
(RE-001).

The routine appends one byte string to the node's shared byte
buffer in MessagePack str format: a header whose form is chosen
by the string length, then the payload bytes verbatim. Its own
FDE is 0x57cf5d0..0x57cf85a (650 bytes); it is reached by 903
direct calls in 440 caller FDEs and by nothing else (no tail
jumps, no stored pointers, no relocations naming it).

Pinned layout and contract (see
research/work-items/RE-001-msgpack-write-str-cf5d0-115/):

- rdi points at the buffer descriptor: +0x00 capacity in bytes,
  +0x08 data pointer, +0x10 current length. The descriptor is the
  same triple the buffer growth routine 0x5963a10 serves. This
  routine reads all three fields and stores the running length
  at +0x10 after every step; it never stores capacity or the
  data pointer itself (only the growth routine does).
- rsi = payload bytes pointer. rdx = payload length in bytes:
  the header decision reads only its low 32 bits (the compares
  are on %ebx/%ebp), while the payload capacity check and the
  memcpy count use the full 64-bit value in %rbx.
- The header, by the 32-bit length L:
    L < 0x20:      one byte, 0xa0 | L            (fixstr)
    L < 0x100:     0xd9, then L as one byte      (str 8)
    L < 0x10000:   0xda, then L big-endian u16   (str 16)
    otherwise:     0xdb, then L big-endian u32   (str 32)
- Append protocol: before every store of n bytes (n is 1, 2 or
  4 for the header pieces, the full string length for the
  payload) the routine compares the remaining capacity
  (capacity - length) with n; when remaining < n it calls the
  growth routine 0x5963a10 with (descriptor, current length,
  additional = n, rcx = 1, r8 = 1), reloads the data pointer
  and length, and stores without re-checking. The payload is a
  single memcpy through GOT slot 0x64df508
  (memcpy@GLIBC_2.14), skipped entirely when the length is 0.
- The single exit stores the constant pair rax = 2, rdx = 0
  and returns. There is no error path and no landing pad in the
  body: the FDE sits under CIE 0 (augmentation "zR") with
  augmentation length 0, so the routine has no LSDA.

The growth routine's body is cited, not pinned, by this packet
(it is the subject of the RE-001 buffer growth packet); the
model takes growth as an injected callable that receives
(length, additional) and must leave the buffer with capacity
>= length + additional, exactly what the routine assumes.
"""

ROUTINE = 0x57CF5D0
GROWTH_ROUTINE = 0x5963A10
MEMCPY_SLOT = 0x64DF508

RETURN_PAIR = (2, 0)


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
    _exact_int(GROWTH_ROUTINE, "growth routine", 1 << 512, -(1 << 512))
    _exact_int(MEMCPY_SLOT, "memcpy slot", 1 << 512, -(1 << 512))
    _exact_tuple(RETURN_PAIR, "return pair")
    _exact_pinned(RETURN_PAIR, "return pair")
    _exact_int(ROUTINE, "routine", 1 << 512, -(1 << 512))

def _exact(value, name):
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    _exact_str(name, "name")
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value


def _bytes_like(value, name):
    if type(value) not in (bytes, bytearray, memoryview):
        raise ValueError("value must be an exact bytes-like buffer")
    _exact_str(name, "name")
    if not isinstance(value, (bytes, bytearray, memoryview)):
        raise ValueError("%s must be a bytes-like buffer" % name)
    # Convert first: len() on a multi-byte-format memoryview
    # counts elements, not the payload bytes.
    return bytes(value)


def header_bytes(length):
    """The MessagePack str header for a length, byte for byte.

    The decision reads only the low 32 bits of the length (the
    disassembly compares %ebx/%ebp), so the argument is masked
    first; the tiers and the big-endian length stores are the
    pinned table.
    """
    _exact_int(length, "length", 1 << 512, -(1 << 512))
    _exact_tables()
    len32 = _exact(length, "length") & 0xFFFFFFFF
    if len32 < 0x20:
        return bytes([0xA0 | len32])
    if len32 < 0x100:
        return bytes([0xD9, len32])
    if len32 < 0x10000:
        return b"\xda" + len32.to_bytes(2, "big")
    return b"\xdb" + len32.to_bytes(4, "big")


class Buffer:
    """The buffer descriptor as this routine sees it.

    capacity (+0x00) and length (+0x10) are counts of bytes;
    data stands in for the allocation behind the +0x08 pointer
    and is always exactly capacity bytes long. grow_requests
    records every (length, additional) pair handed to the
    growth callable, in order.
    """

    def __init__(self, capacity=0, contents=b""):
        _exact_int(capacity, "capacity", 1 << 512, -(1 << 512))
        if type(contents) not in (bytes, bytearray, memoryview):
            raise ValueError("contents must be an exact bytes-like buffer")
        capacity = _exact(capacity, "capacity")
        if capacity < 0:
            raise ValueError("capacity must be non-negative")
        contents = _bytes_like(contents, "contents")
        assert len(contents) <= capacity
        self.capacity = capacity
        self.data = bytearray(capacity)
        self.data[:len(contents)] = contents
        self.length = len(contents)
        self.grow_requests = []

    def bytes(self):
        return bytes(self.data[:self.length])


def pinned_growth(buf):
    """A growth callable with the 0x5963a10 policy for element
    size 1, as pinned by the buffer growth packet: new capacity
    is max(2 * capacity, length + additional, 8). Returns a
    callable taking (length, additional)."""
    if type(buf) is bool or type(buf) is float or (isinstance(buf, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(buf) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("buf must be exact")
    _exact_tables()

    def grow(length, additional):
        _exact(buf.capacity, "capacity")
        _exact(buf.length, "length")
        _exact(length, "length")
        _exact(additional, "additional")
        new_capacity = max(2 * buf.capacity, length + additional, 8)
        new_data = bytearray(new_capacity)
        new_data[:buf.length] = buf.data[:buf.length]
        buf.data = new_data
        buf.capacity = new_capacity

    return grow


def write_str(buf, payload, grow):
    """Append payload to buf in MessagePack str format.

    grow(length, additional) is the growth step: it is invoked
    exactly when a store of additional bytes would not fit, with
    the current length, and must leave capacity >= length +
    additional. Returns the routine's constant pair (2, 0).
    The payload length drives the header through its low 32
    bits and the payload step at full width, as pinned.
    """
    _exact_obj(buf, "buf")
    if type(payload) not in (bytes, bytearray, memoryview):
        raise ValueError("payload must be an exact bytes-like buffer")
    if type(grow) is bool or type(grow) is float or (isinstance(grow, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(grow) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("grow must be exact")
    _exact_tables()
    payload = _bytes_like(payload, "payload")
    # Capacity/length are descriptor qwords: re-read them exact
    # before any store, in case they were mutated after Buffer().
    _exact(buf.capacity, "capacity")
    _exact(buf.length, "length")
    full_length = len(payload)
    header = header_bytes(full_length)

    def ensure(n):
        if buf.capacity - buf.length < n:
            buf.grow_requests.append((buf.length, n))
            grow(buf.length, n)

    def store(chunk):
        ensure(len(chunk))
        start = buf.length
        buf.data[start:start + len(chunk)] = chunk
        buf.length += len(chunk)

    # Header: the first byte is stored alone; the length bytes
    # of the str 8 / str 16 / str 32 forms follow as one store
    # of 1, 2 or 4 bytes, matching the body's store boundaries
    # (and therefore its growth-request boundaries).
    store(header[:1])
    if len(header) > 1:
        store(header[1:])
    # Payload: one capacity decision for the whole string, then
    # a single memcpy; a zero-length payload skips both.
    if full_length:
        ensure(full_length)
        start = buf.length
        buf.data[start:start + full_length] = payload
        buf.length += full_length
    return RETURN_PAIR
