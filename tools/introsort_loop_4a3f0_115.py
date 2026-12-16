"""Model of node #115 pair introsort loop, 0x5d4a3f0..0x5d4a698, with
its adjust-heap helper 0x5d49530..0x5d496cd (RE-001).

The routine sorts a range of 16-byte elements in place (rdi = begin,
rsi = end, exclusive; rdx = depth budget). Each element is a pair of
qwords, ordered ascending by unsigned lexicographic order on
(first, second): the first qwords are compared unsigned, and only
when they are equal are the second qwords compared unsigned.

Pinned algorithm (see research/work-items/RE-001-introsort-loop-4a3f0-115/):

1. Small range: byte count at most 0x100 (16 elements) returns at
   once, sorting nothing. The caller runs the final insertion sort
   over such ranges (see PR #2602's helper and PR #2600's driver).
2. Depth exhausted: depth exactly zero at entry, or the decremented
   depth reaching zero after a partition, runs the heapsort fallback
   over the current range and returns.
3. Otherwise the depth is decremented once per partition level, the
   median of the three candidates (second element, middle element,
   last element) is moved to begin by the compare/swap network, the
   range is Hoare-partitioned around the begin element, the right
   part is sorted by recursion with the decremented depth, and the
   left part is handled by tail iteration.
4. Heapsort fallback: heapify by calling adjust_heap for every parent
   index from (count - 2) // 2 down to 0, then repeatedly move the
   maximum to the end and re-adjust the remaining heap.
5. adjust_heap(first, hole, length, value): sift-down phase moves
   the larger child up into the hole (the right child wins exact
   ties), the even-length tail moves a lone left child up when the
   hole is the last parent, and the push-up phase moves parents
   strictly smaller than the value down until the value's slot is
   found.

The partition scans are unguarded in the binary: the left scan stops
at the first element greater than or equal to the pivot, and the
right scan stops at the first element less than or equal to it. They
cannot run out of range after the median step, because at least one
candidate greater than or equal to the pivot and at least one
candidate less than or equal to it remain inside the range (the
median's two companion candidates). The model indexes directly, so
a partition called without the median step on an unguarded array
may raise IndexError instead of reading out of range.

A pair is a (first, second) tuple of qwords, read at native
width: bits above bit 63 never participate (the binary compares
raw qwords with no check), while bool/non-integer elements are
still refused. Ranges are element-aligned with begin at most
end. The
libstdc++ names (introsort loop, adjust heap) are inference from
the structure; the pinned facts are the disassembly behavior and
the call sites.
"""

MASK = (1 << 64) - 1
SMALL_RANGE_BYTES = 0x100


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
    _exact_int(MASK, "mask", 1 << 512, -(1 << 512))
    _exact_int(SMALL_RANGE_BYTES, "small range bytes", 1 << 512, -(1 << 512))

def _check(pairs):
    if type(pairs) not in (list, tuple):
        raise ValueError("pairs must be an exact list or tuple")
    out = []
    for first, second in pairs:
        if type(first) is not int or type(second) is not int:
            raise ValueError("qword out of range")
        out.append((first & MASK, second & MASK))
    return out


def median_to_first(pairs, lo, hi):
    """Move the median of pairs[lo+1], pairs[mid], pairs[hi-1] to lo.

    Implements the binary's compare/swap network (blocks at
    0x5d4a458, 0x5d4a520, 0x5d4a574, 0x5d4a683) exactly, including
    its tie arms: the first comparison sends an exactly equal
    second element to the greater-or-equal arm, and the shared
    seconds block decides equal-first comparisons by the second
    qword. Equal pairs are indistinguishable, so a tie arm's choice
    among equal candidates has no observable effect.
    """
    if type(pairs) is not list:
        raise ValueError("pairs must be an exact list")
    _exact_int(lo, "lo", 1 << 512, -(1 << 512))
    _exact_int(hi, "hi", 1 << 512, -(1 << 512))
    a = pairs
    p1 = lo + 1
    mid = lo + (hi - lo) // 2
    last = hi - 1
    first_elem, mid_elem, last_elem = a[p1], a[mid], a[last]

    def swap(i, j):
        a[i], a[j] = a[j], a[i]

    if first_elem < mid_elem:
        # Block 0x5d4a458: second element below middle.
        if mid_elem < last_elem:
            swap(lo, mid)  # 0x5d4a478
        elif mid_elem > last_elem:
            # Block 0x5d4a574: middle above last.
            if first_elem < last_elem:
                swap(lo, last)  # 0x5d4a54d
            else:
                swap(lo, p1)  # 0x5d4a590 (includes exact equality)
        else:
            # Middle equals last: the binary takes the 0x5d4a574
            # arm, and the first element is below both.
            swap(lo, last)  # 0x5d4a54d
    else:
        # Block 0x5d4a520: second element at or above middle.
        if first_elem < last_elem:
            swap(lo, p1)  # 0x5d4a590
        elif first_elem > last_elem:
            # Block 0x5d4a683.
            if mid_elem < last_elem:
                swap(lo, last)  # 0x5d4a54d
            elif mid_elem > last_elem:
                swap(lo, mid)  # 0x5d4a478
            elif mid_elem[1] >= last_elem[1]:
                swap(lo, mid)  # 0x5d4a478 via the seconds block
            else:
                swap(lo, last)  # 0x5d4a54d via the seconds block
        else:
            # First element at or above last with equal first
            # qwords (fallthrough to 0x5d4a53a): middle below last
            # takes the last arm; otherwise the seconds block
            # decides. A middle first qword above last's is
            # unreachable here (it would contradict the second
            # element being at or above middle with equal first
            # qwords to last), and the binary's shared seconds
            # block decides it the same way.
            if mid_elem[0] < last_elem[0]:
                swap(lo, last)  # 0x5d4a54d
            elif mid_elem[1] >= last_elem[1]:
                swap(lo, mid)  # 0x5d4a478
            else:
                swap(lo, last)  # 0x5d4a54d


def partition(pairs, lo, hi):
    """Hoare-partition pairs[lo:hi] around pairs[lo]; return the cut.

    The pivot stays at lo. The left scan advances while the element
    is strictly below the pivot; the right scan retreats while the
    element is strictly above it; when the cursors meet or cross,
    the cut is the left cursor. On return, every element in
    [lo, cut) is at most the pivot and every element in [cut, hi)
    is at least the pivot. Assumes the median step ran first (see
    the module docstring for the guard argument).
    """
    if type(pairs) is not list:
        raise ValueError("pairs must be an exact list")
    _exact_int(lo, "lo", 1 << 512, -(1 << 512))
    _exact_int(hi, "hi", 1 << 512, -(1 << 512))
    a = pairs
    pivot = a[lo]
    i = lo + 1
    j = hi
    while True:
        while a[i] < pivot:
            i += 1
        while True:
            j -= 1
            if a[j] <= pivot:
                break
        if i >= j:
            return i
        a[i], a[j] = a[j], a[i]
        i += 1


def adjust_heap(pairs, lo, hole, length, value):
    """Restore the max-heap over pairs[lo:lo+length] around a hole.

    Sift-down: while the hole is above the last parent index
    (length - 1) // 2, move the larger child up into it; the right
    child wins exact ties. Even-length tail: when the length is
    even and the hole is the last parent, move its lone left child
    up. Push-up: while the hole is below its start and its parent
    is strictly below the value, move the parent down. Finally the
    value is stored in the hole. The old hole slot's value is never
    read, only overwritten.

    Caller precondition (as in both binary uses): the value is at
    most every ancestor above the original hole. Heapify passes the
    hole's own element, and the pop loop passes a leaf element with
    the hole at the root, so the push-up never needs to rise above
    the original hole; a value larger than an ancestor above the
    hole would be left below that ancestor, exactly as the binary
    leaves it.
    """
    if type(pairs) is not list:
        raise ValueError("pairs must be an exact list")
    _exact_int(lo, "lo", 1 << 512, -(1 << 512))
    _exact_int(hole, "hole", 1 << 512, -(1 << 512))
    _exact_int(length, "length", 1 << 512, -(1 << 512))
    if type(value) is not tuple or len(value) != 2 or type(value[0]) is not int or type(value[1]) is not int:
        raise ValueError("value must be an exact qword pair")
    a = pairs
    top = hole
    limit = 0 if length == 0 else (length - 1) // 2
    if hole < limit:
        while True:
            second = 2 * (hole + 1)
            first = second - 1
            if a[lo + second] < a[lo + first]:
                winner = first
            else:
                winner = second
            a[lo + hole] = a[lo + winner]
            hole = winner
            if hole >= limit:
                break
    if length % 2 == 0 and hole == (length - 2) // 2:
        child = 2 * hole + 1
        a[lo + hole] = a[lo + child]
        hole = child
    while hole > top:
        parent = (hole - 1) // 2
        if a[lo + parent] < value:
            a[lo + hole] = a[lo + parent]
            hole = parent
        else:
            break
    a[lo + hole] = value


def heapsort(pairs, lo, hi):
    """Sort pairs[lo:hi] with the binary's heapify/pop sequence."""
    if type(pairs) is not list:
        raise ValueError("pairs must be an exact list")
    _exact_int(lo, "lo", 1 << 512, -(1 << 512))
    _exact_int(hi, "hi", 1 << 512, -(1 << 512))
    a = pairs
    count = hi - lo
    hole = (count - 2) // 2
    while True:
        adjust_heap(a, lo, hole, count, a[lo + hole])
        if hole == 0:
            break
        hole -= 1
    last = hi - 1
    while last - lo >= 1:
        old_last = a[last]
        a[last] = a[lo]
        adjust_heap(a, lo, 0, last - lo, old_last)
        last -= 1


def _loop(pairs, lo, hi, depth):
    if type(pairs) is not list:
        raise ValueError("pairs must be an exact list")
    _exact_int(lo, "lo", 1 << 512, -(1 << 512))
    _exact_int(hi, "hi", 1 << 512, -(1 << 512))
    _exact_int(depth, "depth", 1 << 512, -(1 << 512))
    a = pairs
    while True:
        if (hi - lo) * 16 <= SMALL_RANGE_BYTES:
            return
        if depth == 0:
            heapsort(a, lo, hi)
            return
        depth -= 1
        median_to_first(a, lo, hi)
        cut = partition(a, lo, hi)
        _loop(a, cut, hi, depth)
        hi = cut


def introsort_loop(pairs, depth):
    """Run the introsort loop over a list of pairs; return the list.

    Ranges of at most 16 elements are returned unchanged: the
    binary leaves them for the caller's final insertion sort.
    Otherwise the result is the loop's output, which the caller's
    final insertion sort completes to fully sorted order (the loop
    leaves every element within a small partition whose elements
    are already ordered relative to the other partitions).
    """
    if type(pairs) not in (list, tuple):
        raise ValueError("pairs must be an exact list or tuple")
    _exact_int(depth, "depth", 1 << 512, -(1 << 512))
    _exact_tables()
    out = _check(pairs)
    _loop(out, 0, len(out), depth)
    return out
