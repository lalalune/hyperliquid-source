"""Model of node #115 routine 0x5d527a0 (FDE 0x5d527a0..0x5d52b60).

The routine drains a chunked source range into a std::deque-style
destination and then resets the source.  Everything here is pinned
to the disassembly in research/work-items/RE-001-drain-append-527a0-115/;
see that packet's README.md for the field map and the per-branch
derivation.  The model records an observable-effect trace instead of
touching real memory: allocation, chunk stores, map moves, frees and
throws are trace entries, in the order the routine produces them.

Source layout (holder at rsi):
  +0x148  base count (elements held inline before the heap range)
  +0x190  inline table, eight qword slots (elements 0..7)
  +0x198  heap begin pointer (elements 8..)
  +0x1a0  heap end pointer
  count = base + (heap_end - heap_begin) // 8
  element i = inline[i] for i < 8, heap[i - 8] for i >= 8

Destination layout (holder at rdi, deque at +0x1388):
  +0x1388 map (chunk-pointer array), +0x1390 map slot count
  +0x1398/+0x13a0/+0x13a8/+0x13b0 start iterator
  (current, first, last, node)
  +0x13b8/+0x13c0/+0x13c8/+0x13d0 finish iterator
  (current, first, last, node)
  chunks hold 64 qwords (0x200 bytes); a chunk's first slot is 0
  and its last slot is 64 in slot units.

Per element the routine calls the guard at 0x60d5390 with the member
at owner +0x700 (that callee is endbr64; ret only, so it changes
nothing observable), then appends the element to the deque.  When
the finish chunk has exactly one free slot left (finish slot 63)
the append takes the growth path: a fresh 0x200-byte chunk when the
map has a free slot after the finish node, otherwise a map
reallocation (recenter inside the map, or a new doubled map) and
then the chunk allocation.  A deque size of exactly
0xfffffffffffffff raises the length error.
"""

CHUNK_SLOTS = 64
CHUNK_BYTES = 0x200
MAX_SIZE = 0xFFFFFFFFFFFFFFF
GUARD = 0x60D5390
PLT_NEW = 0x63F0DD0
PLT_DELETE = 0x63F0D80
PLT_MEMMOVE = 0x63F0A70

INLINE_CAPACITY = 8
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
    _exact_int(CHUNK_BYTES, "chunk bytes", 1 << 512, -(1 << 512))
    _exact_int(CHUNK_SLOTS, "chunk slots", 1 << 512, -(1 << 512))
    _exact_int(GUARD, "guard", 1 << 512, -(1 << 512))
    _exact_int(INLINE_CAPACITY, "inline capacity", 1 << 512, -(1 << 512))
    _exact_int(MASK64, "mask64", 1 << 512, -(1 << 512))
    _exact_int(MAX_SIZE, "max size", 1 << 512, -(1 << 512))
    _exact_int(PLT_DELETE, "plt delete", 1 << 512, -(1 << 512))
    _exact_int(PLT_MEMMOVE, "plt memmove", 1 << 512, -(1 << 512))
    _exact_int(PLT_NEW, "plt new", 1 << 512, -(1 << 512))

def _qword(name, value):
    _exact_str(name, "name")
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError("%s is not a qword: %r" % (name, value))
    return value & MASK64


class LengthError_(ValueError):
    """__throw_length_error (PLT 0x63f0de0)."""


class BadArrayNewLength(ValueError):
    """__throw_bad_array_new_length (PLT 0x63f0ec0)."""


class BadAlloc(ValueError):
    """__throw_bad_alloc (PLT 0x63f0ed0)."""


class Source:
    """The drained range: eight inline slots, a heap tail, a base count."""

    def __init__(self, inline, heap, base):
        if type(inline) not in (list, tuple):
            raise ValueError("inline must be an exact list or tuple")
        if type(heap) not in (list, tuple):
            raise ValueError("heap must be an exact list or tuple")
        _exact_int(base, "base", 1 << 512, -(1 << 512))
        self.inline = list(inline)
        self.heap = list(heap)
        self.base = base

    def count(self):
        # Base count is the qword at +0x148; the sum wraps at width.
        return (_qword("base", self.base) + len(self.heap)) & MASK64

    def element(self, i):
        _exact_int(i, "i", 1 << 512, -(1 << 512))
        if i < INLINE_CAPACITY:
            return self.inline[i]
        return self.heap[i - INLINE_CAPACITY]


class Deque:
    """A deque as the routine sees it: map slots, iterators in slot units.

    ``slots`` holds one chunk (a list of 64 values) or None per map
    slot.  ``start``/``finish`` are (node index, slot offset) pairs;
    slot offsets run 0..63 and a chunk's first/last are 0/64.
    """

    def __init__(self, slots, start, finish):
        if type(slots) not in (list, tuple):
            raise ValueError("slots must be an exact list or tuple")
        if type(start) not in (list, tuple):
            raise ValueError("start must be an exact list or tuple")
        if type(finish) not in (list, tuple):
            raise ValueError("finish must be an exact list or tuple")
        self.slots = list(slots)
        self.start = tuple(start)
        self.finish = tuple(finish)

    @property
    def map_size(self):
        return len(self.slots)

    def size(self):
        """Element count, exactly as the routine computes it at 0x5d52890.

        (finish.node - start.node - 1) * 64 + finish slot used
        + start chunk remaining.
        """
        span = self.finish[0] - self.start[0]
        return ((span - 1) * CHUNK_SLOTS + self.finish[1]
                + (CHUNK_SLOTS - self.start[1]))


def _alloc_chunk(trace):
    _exact_list(trace, "trace")
    trace.append(("alloc_chunk", PLT_NEW, CHUNK_BYTES))
    return [None] * CHUNK_SLOTS


def map_growth_slots(map_size):
    """New map slot count for the 0x5d52970 growth branch.

    Three slots when the map is empty; otherwise twice the map size
    plus two, with the routine's overflow throws when the count
    passes 0xfffffffffffffff.
    """
    _exact_int(map_size, "map_size", 1 << 512, -(1 << 512))
    map_size = _qword("map_size", map_size)
    if map_size == 0:
        return 3
    new_slots = 2 * (map_size + 1)
    if new_slots > MAX_SIZE:
        if (new_slots >> 61) == 0:
            raise BadAlloc("new map slots exceed the length limit")
        raise BadArrayNewLength("new map slots exceed the length limit")
    return new_slots


def _grow_map(trace, dq):
    """Map reallocation, the 0x5d52970 path.

    Returns the new start-node index.  Recenter when the map is more
    than twice the node span plus two; otherwise allocate a new map
    of 2 * (map_size + 1) slots (3 slots when the map is empty) and
    centre the node pointers in it.  Mirrors the routine's memmove
    and free exactly, including the overflow throws.
    """
    _exact_list(trace, "trace")
    _exact_obj(dq, "dq")
    span = dq.finish[0] - dq.start[0]
    if 2 * (span + 2) < dq.map_size:
        new_start = (dq.map_size - span - 2) // 2
        moved = dq.slots[dq.start[0]:dq.finish[0] + 1]
        trace.append(("memmove_map", PLT_MEMMOVE, new_start,
                      dq.start[0], len(moved)))
        for i, chunk in enumerate(moved):
            dq.slots[new_start + i] = chunk
        for i in range(dq.start[0], new_start):
            dq.slots[i] = None
        for i in range(new_start + len(moved), dq.finish[0] + 1):
            dq.slots[i] = None
        return new_start
    if dq.map_size == 0:
        new_slots = 3
    else:
        new_slots = map_growth_slots(dq.map_size)
    trace.append(("alloc_map", PLT_NEW, new_slots * 8))
    new_start = (new_slots - span - 2) // 2
    new_map = [None] * new_slots
    moved = dq.slots[dq.start[0]:dq.finish[0] + 1]
    if len(moved) == 1:
        trace.append(("copy_one_pointer", dq.start[0], new_start))
    elif len(moved) > 1:
        trace.append(("memmove_map", PLT_MEMMOVE, new_start,
                      dq.start[0], len(moved)))
    for i, chunk in enumerate(moved):
        new_map[new_start + i] = chunk
    old_size = dq.map_size
    trace.append(("free_map", PLT_DELETE, old_size, old_size * 8))
    dq.slots = new_map
    return new_start


def _append_one(trace, dq, value):
    """One deque push, the fast path plus the 0x5d52890 growth path."""
    _exact_list(trace, "trace")
    _exact_obj(dq, "dq")
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    f_node, f_slot = dq.finish
    if f_slot == CHUNK_SLOTS - 1:
        # Growth: the element fills the last slot of the old chunk.
        if dq.size() == MAX_SIZE:
            raise LengthError_("deque size at the length limit")
        free_after = dq.map_size - f_node
        if free_after <= 1:
            new_start = _grow_map(trace, dq)
            shift = new_start - dq.start[0]
            dq.start = (dq.start[0] + shift, dq.start[1])
            dq.finish = (dq.finish[0] + shift, dq.finish[1])
            f_node, f_slot = dq.finish
        chunk = _alloc_chunk(trace)
        dq.slots[f_node + 1] = chunk
        trace.append(("store", f_node, f_slot, value))
        dq.slots[f_node][f_slot] = value
        dq.finish = (f_node + 1, 0)
        return
    trace.append(("store", f_node, f_slot, value))
    dq.slots[f_node][f_slot] = value
    dq.finish = (f_node, f_slot + 1)


def drain(owner_guard_target, dq, source):
    """Run the 0x5d527a0 drain; returns the observable-effect trace.

    ``owner_guard_target`` is the guard callee address the routine
    calls with owner +0x700 (0x60d5390 in the binary).  The trace
    records one ("guard", ...) entry per call: one at entry plus one
    per drained element.
    """
    _exact_int(owner_guard_target, "owner_guard_target", 1 << 512, -(1 << 512))
    _exact_obj(dq, "dq")
    _exact_obj(source, "source")
    _exact_tables()
    guard = _qword("owner_guard_target", owner_guard_target)
    count = source.count()
    # Validate (and mask) exactly the elements the drain will store
    # before any guard/store: inline slots past the count and heap
    # elements the count never reaches stay unread.
    values = [_qword("element", source.element(i))
              for i in range(count)] if count <= INLINE_CAPACITY \
        + len(source.heap) else None
    if values is None:
        raise ValueError("source count exceeds the modelled range")
    trace = [("guard", guard)]
    if count == 0:
        return trace
    for value in values:
        trace.append(("guard", guard))
        _append_one(trace, dq, value)
    if _qword("base", source.base) != 0:
        trace.append(("zero_base",))
        source.base = 0
    if source.heap:
        trace.append(("drain_heap",))
        source.heap = []
    return trace
