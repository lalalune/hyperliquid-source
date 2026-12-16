"""Model of node #115 buffer growth routine 0x5963a10 (RE-001).

The routine is the shared grow step behind the node's byte-buffer
appends: callers whose buffer is full hand it the buffer descriptor
and it computes a new capacity, asks the allocator callee to move
the allocation, and stores the result back. Its own FDE is
0x5963a10..0x5963a9e (142 bytes); it is reached by 15,566 direct
calls in 3,647 caller FDEs and by nothing else (no tail jumps,
no stored pointers, no relocations naming it).

Pinned layout and contract (see
research/work-items/RE-001-buffer-grow-963a10-115/):

- rdi points at the buffer descriptor: +0x00 capacity in elements,
  +0x08 data pointer. The routine reads both and, on success only,
  stores the new data pointer at +0x08 and the new capacity at
  +0x00. The descriptor's +0x10 length field is neither read nor
  written here: the current length arrives as the rsi argument.
- rsi = current length in elements, rdx = additional elements
  requested. rcx is alignment. It becomes r8 for
  the allocator call. r8 on entry is the element width in bytes.
  It drives the minimum and zero check and survives in r9. (At the byte-wise
  JSON writer sites both rcx and r8 are 1.)

Pinned behavior, reproduced exactly:

- If the element size is 0, or length + additional overflows
  64 bits, the routine transfers through GOT slot 0x64df498 to
  the shared failure entry 0x141e264 with edi = 0 and does not
  return. The doubling itself is a bare lea: 2 * capacity wraps
  modulo 2**64 with no check.
- New capacity is max(2 * capacity, length + additional,
  minimum), all comparisons unsigned, where the minimum depends
  only on the element size: 8 for size 1, 4 for sizes 2..0x400,
  1 for sizes 0x401 and up.
- The allocator callee 0x5963650 (FDE 0x5963650..0x5963739) is
  called as alloc(&out, old_capacity, old_data_pointer,
  new_capacity, forwarded_rcx, element_size): the forwarded rcx
  lands in the callee's r8 (alignment) slot and this routine's
  r8 element size in its r9 (element width) slot, matching the
  callee's pinned six-argument contract (see
  tools/alloc_boundary_63650_115.py). It writes a 24-byte result:
  a tag dword at +0x00, a word at +0x08, a word at +0x10. Tag 1
  is the error case: the routine transfers through the same slot
  0x64df498 to 0x141e264 with (rdi, rsi) = (result word +0x08,
  result word +0x10) and does not return; the descriptor keeps
  its old capacity and data pointer. Any other tag is success:
  the +0x08 result word becomes the descriptor's data pointer.
- The routine has no LSDA (its FDE's augmentation length is 0
  and its CIE's augmentation is "zR", with no personality): a
  raise out of the allocator callee runs no cleanup in this
  frame, and the frame holds nothing to clean.

grow accepts a supplied result triple. grow_with_allocator follows
0x5963650 through the actual size guard and allocator selection. The
caller of that function supplies only the leaf allocation result.
See RE-001-node115-reserve-growth for the failure dispatch at 0x141e264.
"""

import inspect
import struct

MASK64 = (1 << 64) - 1

ROUTINE = 0x5963A10
ALLOCATOR_CALLEE = 0x5963650
FAILURE_SLOT = 0x64DF498
FAILURE_ENTRY = 0x141E264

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
    _exact_int(ALLOCATOR_CALLEE, "allocator callee", 1 << 512, -(1 << 512))
    _exact_int(FAILURE_ENTRY, "failure entry", 1 << 512, -(1 << 512))
    _exact_int(FAILURE_SLOT, "failure slot", 1 << 512, -(1 << 512))
    _exact_int(MASK64, "mask64", 1 << 512, -(1 << 512))
    _exact_int(ROUTINE, "routine", 1 << 512, -(1 << 512))

def _exact(value, name, mask=MASK64):
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    _exact_str(name, "name")
    _exact_int(mask, "mask", 1 << 512, -(1 << 512))
    # A native field read exactly: bool/float spellings never alias,
    # wide values wrap to the field width.
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value & mask


class GrowthFailure(Exception):
    """The zero first word at 0x141e264 selects capacity overflow."""


class AllocFailure(GrowthFailure):
    """The allocator-error transfer: same entry and slot, with
    (rdi, rsi) = the allocator result's +0x08 / +0x10 words."""

    def __init__(self, word1, word2):
        _exact_int(word1, "word1", 1 << 512, -(1 << 512))
        _exact_int(word2, "word2", 1 << 512, -(1 << 512))
        super().__init__(f"allocator error pair ({word1:#x}, {word2:#x})")
        self.word1 = word1
        self.word2 = word2


def min_capacity(elem_size):
    """The pinned minimum-capacity table, by element size in
    bytes. Only defined for nonzero sizes: size 0 never reaches
    the table (it takes the failure transfer first)."""
    _exact_int(elem_size, "elem_size", 1 << 512, -(1 << 512))
    # r8 is a qword argument: only its low 64 bits reach the table.
    elem_size = _exact(elem_size, "element size")
    if elem_size == 1:
        return 8
    if elem_size < 0x401:
        return 4
    return 1


def new_capacity(capacity, length, additional, elem_size):
    """The pinned capacity arithmetic, in instruction order.

    Raises GrowthFailure for a zero element size and for a
    length + additional sum that carries out of 64 bits. The
    doubling wraps modulo 2**64 (a bare lea, unchecked): a
    capacity of exactly 2**63 doubles to 0 and loses the max to
    the other two terms, while 2**64 - 1 doubles to 2**64 - 2
    and wins it.
    """
    _exact_int(capacity, "capacity", 1 << 512, -(1 << 512))
    _exact_int(length, "length", 1 << 512, -(1 << 512))
    _exact_int(additional, "additional", 1 << 512, -(1 << 512))
    _exact_int(elem_size, "elem_size", 1 << 512, -(1 << 512))
    _exact_tables()
    # capacity, length, additional and elem_size arrive as qwords
    # (descriptor +0x00, rsi, rdx, r8): read each at 64-bit width
    # before any test, so e.g. an element size of 2**64 is the
    # zero size that takes the failure transfer.
    capacity = _exact(capacity, "capacity")
    length = _exact(length, "length")
    additional = _exact(additional, "additional")
    elem_size = _exact(elem_size, "element size")
    if elem_size == 0:
        raise GrowthFailure("element size 0")
    needed = length + additional
    if needed > MASK64:
        raise GrowthFailure("length + additional overflow")
    doubled = (2 * capacity) & MASK64
    return max(doubled, needed, min_capacity(elem_size))



class Buffer:
    """The buffer descriptor as this routine sees it: capacity
    (+0x00) and data pointer (+0x08). A length field (+0x10) is
    included only so tests can show the routine leaves it alone:
    the current length is an argument, never read from here."""

    def __init__(self, capacity=0, data_ptr=0, length=0):
        _exact_int(capacity, "capacity", 1 << 512, -(1 << 512))
        _exact_int(data_ptr, "data_ptr", 1 << 512, -(1 << 512))
        _exact_int(length, "length", 1 << 512, -(1 << 512))
        self.capacity = capacity
        self.data_ptr = data_ptr
        self.length = length


def grow(buf, length, additional, forwarded, elem_size, allocator):
    """Grow buf's allocation; return the new capacity.

    allocator(old_capacity, old_data_ptr, new_capacity, forwarded,
    elem_size) returns the callee's result triple (tag, word1,
    word2). The final two arguments are the callee's r8 alignment
    and r9 element width. The descriptor only changes on success.
    Legacy fixed-width test callbacks may omit the last parameter.
    """
    _exact_obj(buf, "buf")
    _exact_int(length, "length", 1 << 512, -(1 << 512))
    _exact_int(additional, "additional", 1 << 512, -(1 << 512))
    _exact_int(forwarded, "forwarded", 1 << 512, -(1 << 512))
    _exact_int(elem_size, "elem_size", 1 << 512, -(1 << 512))
    _exact_callable(allocator, "allocator")
    _exact_tables()
    # Read every qword up front, before new_capacity can fail on
    # e.g. a zero element size: which refusal fires must not depend
    # on which other argument is also malformed.
    capacity = _exact(buf.capacity, "capacity")
    data_ptr = _exact(buf.data_ptr, "data pointer")
    length = _exact(length, "length")
    additional = _exact(additional, "additional")
    forwarded = _exact(forwarded, "alignment")
    elem_size = _exact(elem_size, "element size")
    cap = new_capacity(capacity, length, additional, elem_size)
    # The callee takes six arguments: forwarded rcx becomes its
    # r8 alignment and this routine's r8 element width.
    args = (capacity, data_ptr, cap, forwarded, elem_size)
    # The original reserve evidence supplies four-argument callbacks.
    # Select their shape before calling so a callback error cannot cause
    # a second allocation attempt.
    try:
        signature = inspect.signature(allocator)
    except (TypeError, ValueError):
        pass  # No Python signature. Use the complete callee contract.
    else:
        try:
            signature.bind(*args)
        except TypeError:
            signature.bind(*args[:-1])
            args = args[:-1]
    tag, word1, word2 = allocator(*args)
    # 0x5963a74 compares the dword at (%rsp) with 1. Only the low
    # 32 bits of the allocator result tag participate. The result
    # words are qwords; validate them before storing anything, so
    # a refused spelling leaves the descriptor unchanged. word2 is
    # read only on the error arm (handle_error's rsi).
    tag = _exact(tag, "result tag", 0xFFFFFFFF)
    word1 = _exact(word1, "result word +0x08")
    if tag == 1:
        # handle_error tests rdi before using rsi. The byte-size guard
        # writes zero to word1 but leaves the old stack data in word2.
        if word1 == 0:
            raise GrowthFailure("capacity overflow")
        raise AllocFailure(word1, _exact(word2, "result word +0x10"))
    # The result word is stored to descriptor +0x08 as one qword.
    buf.data_ptr = word1
    buf.capacity = cap
    return cap


def grow_with_allocator(buf, length, additional, align, elem_size, allocate, *, initial=None):
    """Model the reserve call through finish_grow to the allocator leaf.

    allocate(kind, args) supplies a result pointer. initial can seed the
    24-byte result area to test the guard's partial write.
    """
    _exact_obj(buf, "buf")
    _exact_int(length, "length", 1 << 512, -(1 << 512))
    _exact_int(additional, "additional", 1 << 512, -(1 << 512))
    _exact_int(align, "align", 1 << 512, -(1 << 512))
    _exact_int(elem_size, "elem_size", 1 << 512, -(1 << 512))
    _exact_callable(allocate, "allocate")
    if initial is not None:
        _exact_image_data(initial, "initial")
    # The original standalone capacity check loads this file by path.
    from tools.alloc_boundary_63650_115 import alloc_boundary

    def finish(old_cap, old_ptr, count, alignment, width):
        result, _ = alloc_boundary(old_cap, old_ptr, count, alignment,
                                   width, allocate, initial)
        return struct.unpack("<QQQ", result)

    return grow(buf, length, additional, align, elem_size, finish)
