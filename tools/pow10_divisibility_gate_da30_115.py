"""Model of node #115 routine 0x593da30: a power-of-ten
divisibility gate over a table-selected element.

The routine takes an out pointer in rdi, an unsigned 64-bit
value in rsi, an unsigned 64-bit index in rdx and a context
pointer in rcx, and answers one question: is the value exactly
divisible by the power of ten that the selected table record's
class byte prescribes? The decision, in order, read from the
whole-function excerpt in the packet:

  1. If index >= the entry count at ctx +0x10, leave through
     the noreturn slot call at 0x64df620 (RELATIVE-resolved to
     0x1680cbf) with rdi = index, rsi = count and rdx = the
     static at 0x6476678. Nothing is written.
  2. Read the element E, the u64 at the index lane of the array
     at ctx +0x08 (32-byte stride; only the first 8 bytes of a
     lane are read). If E >= the bound at ctx +0x28, leave
     through the noreturn slot call at 0x64df830
     (RELATIVE-resolved to 0x1680c10) with rdi = the static at
     0x64768d8. Nothing is written.
  3. Read the class byte T at record E of the table at
     ctx +0x20: offset E * 0x158 + 0x48 (only that one byte of
     the 0x158-byte record is read). If T >= 9, write the tag
     word 0x6a at (out) and return; the payload qword at
     (out) +8 is not written.
  4. If T is in 0..8, the divisor is 10^(8 - T). The routine
     builds it with a multiply ladder (x10 for bit 0 of 8 - T,
     x100 for bit 1, x10000 for bit 2, x10^8 for the T == 0
     remainder arm) and tests value mod divisor with a 32-bit
     div when (value | divisor) fits in 32 bits, else a 64-bit
     div; both compute the exact quotient and remainder. If the
     remainder is 0, write the tag word 0x1a2 at (out) and the
     quotient at (out) +8. Otherwise write 0x6a at (out) and
     leave (out) +8 untouched.

On both return paths rax = rdi. The routine writes nothing
besides the tag word and, on the divisible path, the payload
qword -- in particular never the out bytes +0x02..+0x08 or any
byte past +0x10. It has no direct calls and no tail jumps; the
two slot calls above are its only transfers out, and both are
on failed checks.

Native-width reads: value (rsi) and index (rdx) are u64
registers, count/bound/elements are u64 fields, and the class
byte is one byte, so raw inputs are read modulo 2**64 (the
class byte modulo 256) -- bits above those widths never
participate, e.g. a raw index of 2**64 is index 0 and a raw
value of 2**64 + 10 is the value 10.

The two noreturn exits are modelled as the IndexPanic and
BoundPanic exceptions below: the model raises instead of
writing, which is the observable difference the callers see.
What the callees behind the slots do is not modelled.
"""

import struct
from collections import namedtuple

COUNT_OFFSET = 0x10
ARRAY_OFFSET = 0x08
BOUND_OFFSET = 0x28
RECORDS_OFFSET = 0x20

ELEMENT_STRIDE = 32
RECORD_STRIDE = 0x158
CLASS_BYTE_OFFSET = 0x48

TAG_DIVISIBLE = 0x1A2
TAG_NOT_DIVISIBLE = 0x6A

U64_MAX = 2 ** 64 - 1

GateOutcome = namedtuple("GateOutcome", ["tag", "quotient"])


class IndexPanic(Exception):
    """Model of the index-check exit (slot 0x64df620).

    Carries the argument registers the routine sets on that
    path: index, count, and the static address 0x6476678."""


class BoundPanic(Exception):
    """Model of the bound-check exit (slot 0x64df830).

    The routine sets only rdi on that path, to the static
    address 0x64768d8."""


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
    _exact_int(ARRAY_OFFSET, "array offset", 1 << 512, -(1 << 512))
    _exact_int(BOUND_OFFSET, "bound offset", 1 << 512, -(1 << 512))
    _exact_int(CLASS_BYTE_OFFSET, "class byte offset", 1 << 512, -(1 << 512))
    _exact_int(COUNT_OFFSET, "count offset", 1 << 512, -(1 << 512))
    _exact_int(ELEMENT_STRIDE, "element stride", 1 << 512, -(1 << 512))
    _exact_int(RECORDS_OFFSET, "records offset", 1 << 512, -(1 << 512))
    _exact_int(RECORD_STRIDE, "record stride", 1 << 512, -(1 << 512))
    _exact_int(TAG_DIVISIBLE, "tag divisible", 1 << 512, -(1 << 512))
    _exact_int(TAG_NOT_DIVISIBLE, "tag not divisible", 1 << 512, -(1 << 512))
    _exact_int(U64_MAX, "u64 max", 1 << 512, -(1 << 512))

def _u64(value, label):
    """Read a raw input at native u64 width (modulo 2**64)."""
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    _exact_str(label, "label")
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError("%s must be an unsigned 64-bit integer" % label)
    return value & U64_MAX


class GateContext:
    """The context as the routine sees it.

    ``count`` is the u64 at ctx +0x10. ``elements`` is the
    array at ctx +0x08 reduced to the only lane content the
    routine reads: elements[i] is the u64 at array + i * 32.
    ``bound`` is the u64 at ctx +0x28. ``record_area`` is the
    byte string of the record table at ctx +0x20; the class
    byte for element E is read at E * 0x158 + 0x48, and no
    other byte of the table is read.
    """

    def __init__(self, count, elements, bound, record_area):
        _exact_int(count, "count", 1 << 512, -(1 << 512))
        if type(elements) not in (list, tuple):
            raise ValueError("elements must be an exact list or tuple")
        for _e in elements:
            _exact_int(_e, "elements entry", 1 << 512, -(1 << 512))
        _exact_int(bound, "bound", 1 << 512, -(1 << 512))
        if type(record_area) not in (bytes, bytearray):
            raise ValueError("record_area must be exact bytes or bytearray")
        count = _u64(count, "count")
        bound = _u64(bound, "bound")
        if not isinstance(elements, (list, tuple)):
            raise TypeError("elements must be a list or tuple of u64")
        if count > len(elements):
            raise ValueError("count exceeds supplied elements")
        elements = [_u64(element, "element") for element in elements]
        if not isinstance(record_area, (bytes, bytearray)):
            raise TypeError("record_area must be bytes")
        self.count = count
        self.elements = list(elements)
        self.bound = bound
        self.record_area = bytes(record_area)


def divisor_for(class_byte):
    """The divisor the class byte prescribes, or None.

    T in 0..8 selects 10^(8 - T); T >= 9 selects no divisor and
    the routine takes the immediate 0x6a path.
    """
    _exact_int(class_byte, "class_byte", 1 << 512, -(1 << 512))
    _exact_tables()
    # One byte at record +0x48: only its low 8 bits participate.
    class_byte = _u64(class_byte, "class byte") & 0xFF
    if class_byte >= 9:
        return None
    return 10 ** (8 - class_byte)


def pow10_divisibility_gate(out, value, index, context):
    """Run the gate and write the result into ``out``.

    ``out`` is a bytearray of at least 16 bytes acting as the
    out slot: the tag word is written at out +0 and, on the
    divisible path only, the quotient at out +8; no other byte
    is touched. Returns a GateOutcome(tag, quotient) with
    quotient None on the 0x6a paths. Raises IndexPanic when
    index >= context.count and BoundPanic when the selected
    element is >= context.bound; on both raises nothing is
    written to ``out``.
    """
    if type(out) is not bytearray:
        raise ValueError("out must be an exact bytearray")
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    _exact_int(index, "index", 1 << 512, -(1 << 512))
    _exact_obj(context, "context")
    _exact_tables()
    if not isinstance(out, bytearray):
        raise TypeError("out must be a bytearray")
    if len(out) < 16:
        raise ValueError("out must hold at least 16 bytes")
    value = _u64(value, "value")
    index = _u64(index, "index")
    if not isinstance(context, GateContext):
        raise TypeError("context must be a GateContext")
    if index >= context.count:
        raise IndexPanic(
            "index %#x >= count %#x (static 0x6476678)"
            % (index, context.count))
    element = context.elements[index]
    if element >= context.bound:
        raise BoundPanic(
            "element %#x >= bound %#x (static 0x64768d8)"
            % (element, context.bound))
    offset = element * RECORD_STRIDE + CLASS_BYTE_OFFSET
    if offset >= len(context.record_area):
        # The binary reads the byte from live memory; a short
        # record_area is a model limit, not a binary claim.
        raise ValueError("record_area too short for element %#x" % element)
    class_byte = context.record_area[offset]
    divisor = divisor_for(class_byte)
    if divisor is not None and value % divisor == 0:
        quotient = value // divisor
        struct.pack_into("<Q", out, 8, quotient)
        struct.pack_into("<H", out, 0, TAG_DIVISIBLE)
        return GateOutcome(TAG_DIVISIBLE, quotient)
    struct.pack_into("<H", out, 0, TAG_NOT_DIVISIBLE)
    return GateOutcome(TAG_NOT_DIVISIBLE, None)
