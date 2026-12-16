"""Node #115 threshold store with its minimum recompute.

Maps RE-001 windows 0x5f6c270 (threshold store, 29 bytes) and
0x5f6bfe0 (minimum recompute, 646 bytes) from the digest-verified
node #115 binary (work/hl-node-115.bin, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).

Object layout (all offsets are from the object base; values are
unsigned 64-bit unless noted):

  +0xf30  threshold: the value most recently stored by the setter.
  +0xf28  minimum: the smallest scanned element value that is >= the
         threshold, or the sentinel below when no such value exists.
  +0xdd8  collection size: number of records in the rebuilt collection.
  +0xe60  collection inline base: pointer to the array holding the
         first 8 collection records.
  +0xe68  collection heap begin, +0xe70 heap end, +0xe78 heap cap end:
         the heap array holding collection records past the first 8.
  +0xdb8  scan inline base: pointer to the array holding scan records
         with logical index 0..7.
  +0xdc0  scan heap begin, +0xdc8 scan heap end: the array holding
         scan records with logical index 8 and up.
  +0xd30  scan extra count: added to the scan heap length to give the
         total number of scan records.

A scan record is a 16-byte pair (ignored first qword, element). An
element carries the byte read at element+0xb4 (``flag``) and the
qword read at element+0x20 (``value``).

Setter rule, stated literally: store the new value at +0xf30 first;
if the old minimum at +0xf28 is unsigned-less than the new value,
tail-jump to the recompute; otherwise return. The fast path does not
rescan, so after a decrease the collection and the minimum still
reflect the previous threshold until a later increase triggers a
recompute.

Recompute rule, stated literally:
  1. If the collection size is nonzero, set it to 0; if the heap end
     differs from the heap begin, set the heap end to the heap begin
     (the heap capacity is retained).
  2. Set the minimum to the sentinel 0x00ffffffffffffff.
  3. Scan logical indices 0..total-1, where
     total = (scan heap length) + scan extra count; index <= 7 reads
     the scan inline array, index > 7 reads the scan heap array at
     index - 8.
  4. Per record, skip the record when the element flag byte is
     nonzero (``cmpb $0,0xb4(%rax)`` at 0x5f6c070 reads one byte, so
     a flag of 0x100 reads as zero), and skip it when the element
     value is zero. When the value is unsigned-less than the
     threshold, append the record to the collection (rule 5);
     otherwise set the minimum to the unsigned minimum of the
     current minimum and the value.
  5. Collection append: while the collection size is <= 7, store at
     the inline base + size * 16 -- the inline arm zeroes the record
     and copies only the first dword (``movl $0,(%rax)`` at
     0x5f6c0ef, ``mov (%r12),%edx`` / ``mov %edx,(%rax)`` at
     0x5f6c104/0x5f6c108) plus the element qword, while the heap arm
     copies the full 16-byte record (``movdqu`` at 0x5f6c12b); past
     that, store at the heap end
     when it is below the heap cap end, otherwise grow the heap (new
     capacity 1 when the heap is empty, else twice the heap size,
     capped at 0x7ffffffffffffff elements; growing past that cap
     raises the native length error) and then store.

The native zero-new-capacity growth arm is unreachable for a
well-formed heap (it requires a nonempty heap of size 0) and is not
modelled beyond the guard below. A null element, a missing element
field, or a scan index past the supplied arrays is a model guard
error, not a native behavior: the native code reads those locations
without a check.
"""

MASK64 = (1 << 64) - 1
SENTINEL = 0x00FFFFFFFFFFFFFF
MAX_ELEMENTS = 0x7FFFFFFFFFFFFFF


class ThresholdStoreError(ValueError):
    """Guard error for inputs the native code would read unchecked."""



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
    _exact_int(MASK64, "mask64", 1 << 512, -(1 << 512))
    _exact_int(MAX_ELEMENTS, "max elements", 1 << 512, -(1 << 512))
    _exact_int(SENTINEL, "sentinel", 1 << 512, -(1 << 512))

def _exact(value, bits, name):
    """Read a native field at exact width: bool/float spellings refuse,
    wide values wrap to the field width."""
    _exact_int(bits, "bits", 1 << 512, -(1 << 512))
    _exact_str(name, "name")
    if type(value) is not int:
        raise ThresholdStoreError(
            f"{name} must be an exact {bits}-bit integer")
    return value & ((1 << bits) - 1)


def _u64(value):
    return _exact(value, 64, "value")


def make_obj(f28=0, f30=0, coll_size=0, coll_inline=None,
             coll_heap=None, coll_heap_capacity=0,
             scan_inline=None, scan_heap=None, scan_extra=0):
    """Build an object dict in the layout above."""
    _exact_int(f28, "f28", 1 << 512, -(1 << 512))
    _exact_int(f30, "f30", 1 << 512, -(1 << 512))
    _exact_int(coll_size, "coll_size", 1 << 512, -(1 << 512))
    if coll_inline is not None:
        if type(coll_inline) not in (list, tuple):
            raise ValueError("coll_inline must be an exact list or tuple")
    if coll_heap is not None:
        if type(coll_heap) not in (list, tuple):
            raise ValueError("coll_heap must be an exact list or tuple")
    _exact_int(coll_heap_capacity, "coll_heap_capacity", 1 << 512, -(1 << 512))
    if scan_inline is not None:
        if type(scan_inline) not in (list, tuple):
            raise ValueError("scan_inline must be an exact list or tuple")
    if scan_heap is not None:
        if type(scan_heap) not in (list, tuple):
            raise ValueError("scan_heap must be an exact list or tuple")
    _exact_int(scan_extra, "scan_extra", 1 << 512, -(1 << 512))
    return {
        "f28": _u64(f28),
        "f30": _u64(f30),
        "coll_size": _u64(coll_size),
        "coll_inline": list(coll_inline) if coll_inline is not None else [],
        "coll_heap": list(coll_heap) if coll_heap is not None else [],
        "coll_heap_capacity": _u64(coll_heap_capacity),
        "scan_inline": list(scan_inline) if scan_inline is not None else [],
        "scan_heap": list(scan_heap) if scan_heap is not None else [],
        "scan_extra": _u64(scan_extra),
    }


def make_element(flag, value):
    return {"flag": _exact(flag, 8, "flag"), "value": _u64(value)}


def collection(obj):
    """The rebuilt collection in scan order."""
    _exact_dict(obj, "obj")
    size = _u64(obj["coll_size"])
    head = obj["coll_inline"][:min(size, 8)]
    tail = obj["coll_heap"][:max(size - 8, 0)] if size > 8 else []
    return head + tail


def _append_record(obj, record):
    _exact_dict(obj, "obj")
    if type(record) not in (list, tuple):
        raise ValueError("record must be an exact list or tuple")
    size = obj["coll_size"]
    if size <= 7:
        # Inline arm: first qword is zeroed, then only its low dword
        # is copied from the scan record.
        record = (_exact(record[0], 32, "record first dword"), record[1])
        inline = obj["coll_inline"]
        if len(inline) <= size:
            inline.append(record)
        else:
            inline[size] = record
    else:
        heap = obj["coll_heap"]
        if len(heap) >= obj["coll_heap_capacity"]:
            if len(heap) == MAX_ELEMENTS:
                raise OverflowError("length_error: heap at max elements")
            if len(heap) == 0:
                obj["coll_heap_capacity"] = 1
            else:
                obj["coll_heap_capacity"] = min(2 * len(heap), MAX_ELEMENTS)
        # Heap arm copies the full 16-byte record (movdqu): the first
        # qword is preserved whole, at qword width.
        heap.append((_exact(record[0], 64, 'record first qword'), record[1]))
    obj["coll_size"] = size + 1


def recompute(obj):
    """The 0x5f6bfe0 minimum recompute, exactly as traced."""
    _exact_dict(obj, "obj")
    # Validate every field the scan will read before clearing the
    # collection or the minimum: a refused spelling changes nothing.
    threshold = _u64(obj["f30"])
    coll_size = _u64(obj["coll_size"])
    coll_heap_capacity = _u64(obj["coll_heap_capacity"])
    # +0xd30 is a qword count: the total wraps at 64 bits.
    total = _u64(len(obj["scan_heap"]) + _u64(obj["scan_extra"]))
    for i in range(total):
        if i <= 7:
            if i >= len(obj["scan_inline"]):
                raise ThresholdStoreError(
                    "scan index %d past scan inline array" % i)
            record = obj["scan_inline"][i]
        else:
            j = i - 8
            if j >= len(obj["scan_heap"]):
                raise ThresholdStoreError(
                    "scan index %d past scan heap array" % i)
            record = obj["scan_heap"][j]
        try:
            element = record[1]
        except (TypeError, IndexError):
            raise ThresholdStoreError("scan record is not a pair: %r" % (record,))
        if element is None:
            raise ThresholdStoreError("scan record element is null")
        try:
            flag = _exact(element["flag"], 8, "flag")
            value = _u64(element["value"])
        except (TypeError, KeyError):
            raise ThresholdStoreError("element missing flag/value: %r" % (element,))
        # The record's first qword is read only on the append arm.
        if flag == 0 and 0 < value < threshold:
            _exact(record[0], 64, "record first qword")
    # Store the wrapped size/capacity back (after pre-validation,
    # so a refused scan changes nothing): a mutated wide capacity
    # reads at qword width in the append growth check, and the
    # retained capacity is the wrapped value.
    obj["coll_size"] = coll_size
    obj["coll_heap_capacity"] = coll_heap_capacity
    if obj["coll_size"] != 0:
        obj["coll_size"] = 0
    # Heap end := heap begin; capacity retained.
    obj["coll_heap"] = []
    obj["f28"] = SENTINEL
    obj["f30"] = threshold
    for i in range(total):
        if i <= 7:
            if i >= len(obj["scan_inline"]):
                raise ThresholdStoreError(
                    "scan index %d past scan inline array" % i)
            record = obj["scan_inline"][i]
        else:
            j = i - 8
            if j >= len(obj["scan_heap"]):
                raise ThresholdStoreError(
                    "scan index %d past scan heap array" % i)
            record = obj["scan_heap"][j]
        try:
            element = record[1]
        except (TypeError, IndexError):
            raise ThresholdStoreError("scan record is not a pair: %r" % (record,))
        if element is None:
            raise ThresholdStoreError("scan record element is null")
        try:
            flag = _exact(element["flag"], 8, "flag")
            value = _u64(element["value"])
        except (TypeError, KeyError):
            raise ThresholdStoreError("element missing flag/value: %r" % (element,))
        if flag != 0:
            continue
        if value == 0:
            continue
        if value < obj["f30"]:
            _append_record(obj, record)
        elif value < obj["f28"]:
            obj["f28"] = value
    return None


def set_threshold(obj, value):
    """The 0x5f6c270 threshold store with its recompute tail jump."""
    _exact_dict(obj, "obj")
    _exact_tables()
    # Validate the new value and the old minimum before the store:
    # a refused spelling leaves +0xf30 untouched.
    value = _u64(value)
    old_min = _u64(obj["f28"])
    obj["f30"] = value
    # +0xf28 is a qword: the old minimum compares at native width.
    obj["f28"] = old_min
    if obj["f28"] < value:
        recompute(obj)
    return None
