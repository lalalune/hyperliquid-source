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
arrays plain lists or tuples, and every qword a plain int. The
model's own cleared markers, when present, must be exact bools and
must not already be set: a torn-down holder is refused instead of
re-emitting destructor calls and sized deletes for heap segments
that were already cleared. The whole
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


def _qword(name, value):
    """Read a count/pointer/capacity field at native qword width."""
    if type(value) is not int:
        raise ValueError("%s is not a qword: %r" % (name, value))
    return value & MASK64


def _exact_dict(name, value, allowed):
    if type(value) is not dict or any(type(key) is not str
                                      for key in value) or not (
            set(value) <= allowed):
        raise ValueError("%s is not an exact plain dict: %r"
                         % (name, value))
    return value


def _snapshot(name, value):
    """Copy an exact list/tuple array; refuse dict/str/set/generator
    aliasing and list subclasses with lying iteration."""
    # Identity, not membership: a subclass metaclass can lie in
    # __eq__ and pass a `type(value) in (list, tuple)` check.
    if type(value) is not list and type(value) is not tuple:
        raise ValueError("%s is not a plain list/tuple: %r"
                         % (name, value))
    return list(value)


def _cleared(container, key):
    """A cleared marker the model itself writes: absent or exact
    False means not yet torn down. A non-bool spelling (1, "junk")
    is not that marker, and exact True means this segment was
    already cleared, so tearing it down again would double-emit
    its destructor calls / sized deletes."""
    if key not in container:
        return
    value = container[key]
    if type(value) is not bool:
        raise ValueError("%s is not an exact bool: %r" % (key, value))
    if value:
        raise ValueError("%s already cleared" % (key,))


def _field(container, key):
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
    total = len(heap) + count
    if count > 8 or min(total, 8) > len(inline):
        raise ValueError("%s count %d does not fit its segments"
                         % (name, count))
    return [inline[i] if i <= 7 else heap[i - 8]
            for i in range(total)]


def _pointer(name, value):
    """A pointer-list element: None, or an exact qword."""
    if value is None:
        return None
    return _qword(name, value)


def _dispose_plan(item):
    """(ptr, size) for one disposed item, size None when its pointer
    is its inline slot. field10 is read only on the heap arm."""
    _exact_dict("item", item,
                {"ptr", "field10", "addr", "target_pairs"})
    ptr = _qword("ptr", _field(item, "ptr"))
    addr = _qword("addr", _field(item, "addr"))
    if ptr == (addr + 0x10) & MASK64:
        return (ptr, None)
    size = (_qword("field10", _field(item, "field10")) + 1) & MASK64
    return (ptr, size)


def _record_plan(record):
    _exact_dict("record", record, {
        "inline_items", "heap_items", "inline_count", "ptrs_inline",
        "ptrs_heap", "ptr_count", "heap_items_cleared",
        "ptrs_heap_cleared"})
    _cleared(record, "heap_items_cleared")
    _cleared(record, "ptrs_heap_cleared")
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
        _exact_dict("item", item,
                {"ptr", "field10", "addr", "target_pairs"})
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
    _exact_dict("holder", holder, {
        "records", "phase2_inline", "phase2_heap", "phase2_count",
        "phase3_inline", "phase3_heap", "phase3_count", "tail_scalar",
        "phase2_heap_cleared", "phase3_heap_cleared"})
    _cleared(holder, "phase2_heap_cleared")
    _cleared(holder, "phase3_heap_cleared")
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
    for ptr in ptrs:
        if ptr is None or ptr == 0:
            continue
        events.append(("call", dtor, ptr))
        events.append(("delete", ptr, size))


def teardown_holder(holder):
    """Run the whole routine on a holder dict; return the event list."""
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
