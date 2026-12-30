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
     the inline base + size * 16 -- the inline arm writes only the
     first dword (``movl $0,(%rax)`` at 0x5f6c0ef,
     ``mov (%r12),%edx`` / ``mov %edx,(%rax)`` at
     0x5f6c104/0x5f6c108) plus the element qword, so a reused slot
     keeps its stale bytes at +0x4..+0x7, while the heap arm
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



def _exact(value, bits, name):
    """Read a native field at exact width: bool/float spellings refuse,
    wide values wrap to the field width."""
    if type(value) is not int:
        raise ThresholdStoreError(
            f"{name} must be an exact {bits}-bit integer")
    return value & ((1 << bits) - 1)


def _u64(value):
    return _exact(value, 64, "value")


def _exact_obj(obj):
    # The object is the documented plain dict of layout fields: a
    # dict subclass spells the field reads/writes through its own
    # __getitem__/__setitem__, and a non-dict crashes raw.
    if type(obj) is not dict:
        raise ThresholdStoreError("obj must be an exact dict")
    if any(type(key) is not str for key in obj) or set(obj) != {
            "f28", "f30", "coll_size", "coll_inline",
            "coll_heap", "coll_heap_capacity",
            "scan_inline", "scan_heap", "scan_extra"}:
        # The documented layout carries every field: a dropped
        # field crashed collection/set_threshold/recompute with
        # a raw KeyError (sometimes after the threshold store),
        # and an extra field is a slot nobody reads.
        raise ThresholdStoreError(
            "obj must carry exactly the documented fields")
    return obj


def _exact_array(value, name):
    # The inline/heap/scan arrays are plain lists of records: a
    # str/dict/set spelling iterates into characters/keys/elements
    # nobody stored, and a list subclass spells the reads.
    if type(value) is not list:
        raise ThresholdStoreError("%s must be an exact list" % name)
    return value


def make_obj(f28=0, f30=0, coll_size=0, coll_inline=None,
             coll_heap=None, coll_heap_capacity=0,
             scan_inline=None, scan_heap=None, scan_extra=0):
    """Build an object dict in the layout above."""
    return {
        "f28": _u64(f28),
        "f30": _u64(f30),
        "coll_size": _u64(coll_size),
        "coll_inline": (list(_exact_array(coll_inline, "coll_inline"))
                        if coll_inline is not None else []),
        "coll_heap": (list(_exact_array(coll_heap, "coll_heap"))
                      if coll_heap is not None else []),
        "coll_heap_capacity": _u64(coll_heap_capacity),
        "scan_inline": (list(_exact_array(scan_inline, "scan_inline"))
                        if scan_inline is not None else []),
        "scan_heap": (list(_exact_array(scan_heap, "scan_heap"))
                      if scan_heap is not None else []),
        "scan_extra": _u64(scan_extra),
    }


def make_element(flag, value):
    return {"flag": _exact(flag, 8, "flag"), "value": _u64(value)}


def collection(obj):
    """The rebuilt collection in scan order.

    +0xdd8 (`coll_size`) is the inline stack count (0..8, incremented
    only on the inline arm 0x5f6c0dd..0x5f6c0fd); records past the 8
    inline slots live in the heap vector (`coll_heap`, +0xe68/+0xe70),
    matching rocksdb::autovector<T, 8>.
    """
    _exact_obj(obj)
    size = _u64(obj["coll_size"])
    # +0xdd8 is the inline count, 0..8 by construction: a size
    # past 8 certified a collection no append sequence built,
    # and an inline array shorter than the size silently
    # truncated the rebuilt collection to whatever was supplied.
    if size > 8:
        raise ThresholdStoreError("coll_size is past the 8 inline slots")
    inline = _exact_array(obj["coll_inline"], "coll_inline")
    if len(inline) < size:
        raise ThresholdStoreError(
            "coll_inline holds fewer records than coll_size")
    head = inline[:size]
    tail = (_exact_array(obj["coll_heap"], "coll_heap")
            if size >= 8 else [])
    return head + list(tail)


def _stale_high_dword(slot):
    """The bytes at +0x4..+0x7 of a reused inline slot, in place."""
    if type(slot) not in (tuple, list) or len(slot) != 2:
        raise ThresholdStoreError("inline slot record is not a pair")
    return _exact(slot[0], 64, "inline slot first qword") & ~0xFFFFFFFF


def _append_record(obj, record):
    size = _u64(obj["coll_size"])
    if size <= 7:
        # Inline arm (0x5f6c0dd..0x5f6c113): zero low dword + element,
        # increment +0xdd8 inline count (up to 8), then copy low
        # dword + element. Both first-field stores (0x5f6c0ef,
        # 0x5f6c108) are dwords: a reused slot keeps its high dword.
        # An unsupplied slot has no known stale bytes and reads zero.
        first = _exact(record[0], 32, "record first dword")
        inline = obj["coll_inline"]
        if len(inline) <= size:
            inline.append((first, record[1]))
        else:
            inline[size] = (_stale_high_dword(inline[size]) | first,
                            record[1])
        obj["coll_size"] = (size + 1) & MASK64
    else:
        # Heap arm (0x5f6c118..0x5f6c258): pushes onto +0xe68/+0xe70
        # vector without modifying +0xdd8 (`coll_size` stays at 8).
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


def recompute(obj):
    """The 0x5f6bfe0 minimum recompute, exactly as traced."""
    # Validate every field the scan will read before clearing the
    # collection or the minimum: a refused spelling changes nothing.
    _exact_obj(obj)
    for _name in ("coll_inline", "coll_heap", "scan_inline", "scan_heap"):
        _exact_array(obj[_name], _name)
    threshold = _u64(obj["f30"])
    coll_size = _u64(obj["coll_size"])
    coll_heap_capacity = _u64(obj["coll_heap_capacity"])
    # +0xd30 is a qword count: the total wraps at 64 bits.
    total = _u64(len(obj["scan_heap"]) + _u64(obj["scan_extra"]))
    appended = 0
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
            raise ThresholdStoreError("scan record is not a pair")
        if element is None:
            raise ThresholdStoreError("scan record element is null")
        if type(element) is not dict:
            # A dict subclass spells flag/value through __getitem__.
            raise ThresholdStoreError(
                "element must be an exact dict")
        if any(type(key) is not str for key in element) or not (
                set(element) <= {"flag", "value"}):
            raise ThresholdStoreError(
                "element carries undocumented keys")
        try:
            flag = _exact(element["flag"], 8, "flag")
            value = _u64(element["value"])
        except (TypeError, KeyError):
            raise ThresholdStoreError("element missing flag/value")
        # The record's first qword is read only on the append arm.
        if flag == 0 and 0 < value < threshold:
            _exact(record[0], 64, "record first qword")
            # An inline append reuses the slot's stale high dword.
            if appended < min(8, len(obj["coll_inline"])):
                _stale_high_dword(obj["coll_inline"][appended])
            appended += 1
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
            raise ThresholdStoreError("scan record is not a pair")
        if element is None:
            raise ThresholdStoreError("scan record element is null")
        if type(element) is not dict:
            # A dict subclass spells flag/value through __getitem__.
            raise ThresholdStoreError(
                "element must be an exact dict")
        try:
            flag = _exact(element["flag"], 8, "flag")
            value = _u64(element["value"])
        except (TypeError, KeyError):
            raise ThresholdStoreError("element missing flag/value")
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
    # Validate the new value and the old minimum before the store:
    # a refused spelling leaves +0xf30 untouched.
    _exact_obj(obj)
    value = _u64(value)
    old_min = _u64(obj["f28"])
    obj["f30"] = value
    # +0xf28 is a qword: the old minimum compares at native width.
    obj["f28"] = old_min
    if obj["f28"] < value:
        recompute(obj)
    return None
