"""Model of node #115 routine 0x5d511b0: holder teardown (RE-001).

The routine takes a holder in rdi and returns nothing. It destroys,
in order: every record in the records array, then two holder pointer
lists, then a tail scalar. Every list follows one shape: an 8-slot
inline segment, a heap segment with begin/end fields, and an
inline-count field. Element i of a list comes from the inline segment
when i <= 7 and from the heap segment at index i - 8 otherwise, and
the loop runs heap_count + inline_count times. The binary's threshold
is the fixed constant 8, so well-formed inputs have inline_count == 8;
that is the case the tests exercise.

Data model (plain dicts, mirroring the binary's fields):
  item: {"ptr": int, "field10": int, "addr": int,
         "target_pairs": [slot, ...]}  # slot = vtable+0x100 value
  record: {"inline_items": [item], "heap_items": [item],
           "inline_count": int,
           "ptrs_inline": [int|None], "ptrs_heap": [int|None],
           "ptr_count": int}
  holder: {"records": [record],
           "phase2_inline": [int|None], "phase2_heap": [int|None],
           "phase2_count": int,
           "phase3_inline": [int|None], "phase3_heap": [int|None],
           "phase3_count": int,
           "tail_scalar": int|None}

Events recorded, in order: ("notify", slot, item_index) for virtual
calls, ("call", callee, ptr) for destructor calls, and
("delete", ptr, size) for sized deletes.

Shapes are read exactly: holder/record/item must be plain dicts,
arrays plain lists or tuples, and every qword a plain int. The whole
holder is read once into a validated plan before the first event or
mutation, so a malformed shape is refused side-effect-free and no
slot can change meaning between validation and teardown. Slots the
binary never reads stay unread: field10 of an inline-skipped item,
items/pointers past the visited prefix of a list, and a null tail.
"""

NOOP_SLOT = 0x5D48450
REC_DTOR = 0x5D8D820
PHASE2_DTOR = 0x5F10D40
PHASE3_DTOR = 0x5F04800
TAIL_DTOR = 0x5F3C850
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
    _exact_str(name, "name")
    if type(value) is not dict:
        raise ValueError("value must be an exact dict")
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
    _exact_int(NOOP_SLOT, "noop slot", 1 << 512, -(1 << 512))
    _exact_int(PHASE2_DTOR, "phase2 dtor", 1 << 512, -(1 << 512))
    _exact_int(PHASE3_DTOR, "phase3 dtor", 1 << 512, -(1 << 512))
    _exact_int(REC_DTOR, "rec dtor", 1 << 512, -(1 << 512))
    _exact_int(TAIL_DTOR, "tail dtor", 1 << 512, -(1 << 512))

def _qword(name, value):
    """Read a count/pointer/capacity field at native qword width."""
    _exact_str(name, "name")
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    if type(value) is not int:
        raise ValueError("%s is not a qword: %r" % (name, value))
    return value & MASK64


def _exact_dict(name, value):
    _exact_str(name, "name")
    if type(value) is not dict:
        raise ValueError("value must be an exact dict")
    if type(value) is not dict or any(type(key) is not str
                                      for key in value):
        raise ValueError("%s is not a plain dict: %r" % (name, value))
    return value


def _snapshot(name, value):
    """Copy an exact list/tuple array; refuse dict/str/set/generator
    aliasing and list subclasses with lying iteration."""
    _exact_str(name, "name")
    if type(value) not in (list, tuple):
        raise ValueError("value must be an exact list or tuple")
    # Identity, not membership: a subclass metaclass can lie in
    # __eq__ and pass a `type(value) in (list, tuple)` check.
    if type(value) is not list and type(value) is not tuple:
        raise ValueError("%s is not a plain list/tuple: %r"
                         % (name, value))
    return list(value)


def _field(container, key):
    if type(container) is not dict:
        raise ValueError("container must be an exact dict")
    _exact_str(key, "key")
    try:
        return container[key]
    except KeyError:
        raise ValueError("missing field %r" % (key,)) from None


def _list_elements(name, inline, heap, count):
    """Elements of one shaped list, in the binary's visiting order.

    count is the already-masked inline count. The loop runs
    len(heap) + count times, taking inline[i] for i <= 7 and
    heap[i - 8] after that, so a count above 8 or an inline segment
    shorter than the visited prefix can never be satisfied; refuse
    it here instead of indexing past the segment mid-teardown.
    """
    _exact_str(name, "name")
    if type(inline) not in (list, tuple):
        raise ValueError("inline must be an exact list or tuple")
    if type(heap) not in (list, tuple):
        raise ValueError("heap must be an exact list or tuple")
    _exact_int(count, "count", 1 << 512, -(1 << 512))
    total = len(heap) + count
    if count > 8 or min(total, 8) > len(inline):
        raise ValueError("%s count %d does not fit its segments"
                         % (name, count))
    return [inline[i] if i <= 7 else heap[i - 8]
            for i in range(total)]


def _pointer(name, value):
    """A pointer-list element: None, or an exact qword."""
    _exact_str(name, "name")
    if value is not None:
        _exact_int(value, "value", 1 << 512, -(1 << 512))
    if value is None:
        return None
    return _qword(name, value)


def _dispose_plan(item):
    """(ptr, size) for one disposed item, size None when its pointer
    is its inline slot. field10 is read only on the heap arm."""
    if type(item) is not dict:
        raise ValueError("item must be an exact dict")
    _exact_dict("item", item)
    ptr = _qword("ptr", _field(item, "ptr"))
    addr = _qword("addr", _field(item, "addr"))
    if ptr == (addr + 0x10) & MASK64:
        return (ptr, None)
    size = (_qword("field10", _field(item, "field10")) + 1) & MASK64
    return (ptr, size)


def _record_plan(record):
    if type(record) is not dict:
        raise ValueError("record must be an exact dict")
    _exact_dict("record", record)
    inline_items = _snapshot("inline_items",
                             _field(record, "inline_items"))
    heap_items = _snapshot("heap_items", _field(record, "heap_items"))
    inline_count = _qword("inline_count",
                          _field(record, "inline_count"))
    ptrs_inline = _snapshot("ptrs_inline",
                            _field(record, "ptrs_inline"))
    ptrs_heap = _snapshot("ptrs_heap", _field(record, "ptrs_heap"))
    ptr_count = _qword("ptr_count", _field(record, "ptr_count"))

    # 1. Notify plan: virtual handler slots per visited item.
    notify = []
    visited = _list_elements("inline_items", inline_items, heap_items,
                             inline_count)
    for idx, item in enumerate(visited):
        _exact_dict("item", item)
        pairs = _snapshot("target_pairs", _field(item, "target_pairs"))
        notify.append((idx, [_qword("slot", slot) for slot in pairs]))
    # 2. Pop plan: inline items in reverse index order. The pop loop
    # indexes inline_items[count - 1 .. 0], so count must fit it.
    if inline_count > len(inline_items):
        raise ValueError("inline_count %d does not fit inline_items"
                         % inline_count)
    pop = [_dispose_plan(inline_items[i])
           for i in range(inline_count - 1, -1, -1)]
    # 3. Heap items in forward order.
    heap = [_dispose_plan(item) for item in heap_items]
    # 4. The record's pointer array.
    ptrs = [_pointer("ptr", ptr)
            for ptr in _list_elements("ptrs_inline", ptrs_inline,
                                      ptrs_heap, ptr_count)]
    return (record, notify, pop, heap, ptrs, ptr_count)


def _pointer_list_plan(name, holder, inline_key, heap_key, count_key):
    _exact_str(name, "name")
    if type(holder) is not dict:
        raise ValueError("holder must be an exact dict")
    _exact_str(inline_key, "inline_key")
    _exact_str(heap_key, "heap_key")
    _exact_str(count_key, "count_key")
    inline = _snapshot(inline_key, _field(holder, inline_key))
    heap = _snapshot(heap_key, _field(holder, heap_key))
    count = _qword(count_key, _field(holder, count_key))
    return [_pointer("ptr", ptr)
            for ptr in _list_elements(name, inline, heap, count)]


def _holder_plan(holder):
    """Read and validate every slot the teardown will use, in
    traversal order, before the first event or mutation. Unread arms
    (inline-skipped field10, unvisited items/pointers, null tail)
    stay unread."""
    if type(holder) is not dict:
        raise ValueError("holder must be an exact dict")
    _exact_dict("holder", holder)
    records = [_record_plan(record)
               for record in _snapshot("records",
                                       _field(holder, "records"))]
    phase2 = _pointer_list_plan("phase2_inline", holder,
                                "phase2_inline", "phase2_heap",
                                "phase2_count")
    phase3 = _pointer_list_plan("phase3_inline", holder,
                                "phase3_inline", "phase3_heap",
                                "phase3_count")
    tail = _pointer("tail_scalar", _field(holder, "tail_scalar"))
    return (records, phase2, phase3, tail)


def _emit_pointer_list(ptrs, dtor, size, events):
    if type(ptrs) not in (list, tuple):
        raise ValueError("ptrs must be an exact list or tuple")
    _exact_int(dtor, "dtor", 1 << 512, -(1 << 512))
    _exact_int(size, "size", 1 << 512, -(1 << 512))
    if type(events) not in (list, tuple):
        raise ValueError("events must be an exact list or tuple")
    for ptr in ptrs:
        if ptr is None or ptr == 0:
            continue
        events.append(("call", dtor, ptr))
        events.append(("delete", ptr, size))


def teardown_holder(holder):
    """Run the whole routine on a holder dict; return the event list."""
    if type(holder) is not dict:
        raise ValueError("holder must be an exact dict")
    _exact_tables()
    records, phase2, phase3, tail = _holder_plan(holder)
    events = []
    for record, notify, pop, heap, ptrs, ptr_count in records:
        for idx, slots in notify:
            for slot in slots:
                if slot == NOOP_SLOT:
                    continue
                events.append(("notify", slot, idx))
        for ptr, size in pop:
            if size is not None:
                events.append(("delete", ptr, size))
        record["inline_count"] = 0
        for ptr, size in heap:
            if size is not None:
                events.append(("delete", ptr, size))
        record["heap_items_cleared"] = True
        _emit_pointer_list(ptrs, REC_DTOR, 0x290, events)
        if ptr_count != 0:
            record["ptr_count"] = 0
        record["ptrs_heap_cleared"] = True
    _emit_pointer_list(phase2, PHASE2_DTOR, 0xD20, events)
    holder["phase2_count"] = 0
    holder["phase2_heap_cleared"] = True
    _emit_pointer_list(phase3, PHASE3_DTOR, 0x58, events)
    holder["phase3_count"] = 0
    holder["phase3_heap_cleared"] = True
    holder["tail_scalar"] = None
    if tail is not None and tail != 0:
        events.append(("call", TAIL_DTOR, tail))
        events.append(("delete", tail, 0x10))
    return events


def empty_holder():
    return {"records": [], "phase2_inline": [], "phase2_heap": [],
            "phase2_count": 0, "phase3_inline": [], "phase3_heap": [],
            "phase3_count": 0, "tail_scalar": None}


def _item(ptr, field10, addr, pairs):
    return {"ptr": ptr, "field10": field10, "addr": addr,
            "target_pairs": pairs}
