"""Python model of the node #115 sort pipeline pinned by
RE-001-sort-pipeline-53470-115.

Routines (node #115, work/hl-node-115.bin):
  * sort entry        0x5d53470..0x5d53577
  * introsort loop    0x5d4c1c0..0x5d4c8cf
  * heap sift-down    0x5d4bce0..0x5d4c15a
  * less-than predicate 0x5d4a830..0x5d4a90f
  * element swap      0x5d496d0..0x5d49739
  * insertion-sort pass 0x5d4ba10..0x5d4bcd7
  * single-element insertion step 0x5d4b3f0..0x5d4b5c0

The container is an SSO indexed store of 8-byte element handles:
slots 0..31 live inline (base + 0x108); slots 32 and up live in a
heap table whose stored pointer (base + 0x110) points at the slot
for element 32, so slot i > 31 sits at heap - 0x100 + i * 8.

Elements carry a 32-bit key read through the virtual slot +0x30
(compared unsigned: `cmp %edx,%r12d` / `jb` at 0x5d4a8a0) and a
tie-break read through the virtual slot +0x10 (taken only
when the keys are equal and the object's vtable slot +0xd0 matches
the expected function at 0x5d48410, the value the RELATIVE
relocation at 0x64ecfb0 installs at load time; on a mismatch the
binary instead calls the +0xd0 slot itself). The model injects
those two reads as callables so the ordering is testable without
the target's vtables.
"""

THRESHOLD = 16
INLINE_CAPACITY = 32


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
    _exact_int(INLINE_CAPACITY, "inline capacity", 1 << 512, -(1 << 512))
    _exact_int(THRESHOLD, "threshold", 1 << 512, -(1 << 512))

def _exact(value, name, mask=0xFFFFFFFF):
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    _exact_str(name, "name")
    _exact_int(mask, "mask", 1 << 512, -(1 << 512))
    # A native field read exactly: bool/float spellings never
    # alias, wide values wrap to the field width.
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value & mask


def _index(value, length):
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    _exact_int(length, "length", 1 << 512, -(1 << 512))
    # A slot index: exact, and never a from-the-end spelling.
    if type(value) is not int or value < 0 or value >= length:
        raise IndexError("slot index out of range: %r" % (value,))
    return value


def depth_limit(count):
    """2 * floor(log2(count)), exactly as the sort entry computes
    it: bsr(count), then doubled. count 0 never reaches this."""
    _exact_int(count, "count", 1 << 512, -(1 << 512))
    if type(count) is not int or count < 0 or count >= (1 << 64):
        raise ValueError("depth_limit count must be an exact count")
    if count == 0:
        raise ValueError("depth_limit count must be nonzero")
    return 2 * (count.bit_length() - 1)


class SsoList:
    """The indexed container. `data` is the element sequence;
    `address_kind(i)` reports where the binary stores slot i."""

    def __init__(self, elements):
        if type(elements) not in (list, tuple, range):
            raise ValueError("elements must be an exact list, tuple or range")
        self.data = list(elements)

    def __len__(self):
        return len(self.data)

    def address_kind(self, i):
        _exact_int(i, "i", 1 << 512, -(1 << 512))
        if type(i) is not int or i < 0:
            raise IndexError("slot index out of range: %r" % (i,))
        return "inline" if i <= INLINE_CAPACITY - 1 else "heap"

    def slot(self, i):
        _exact_int(i, "i", 1 << 512, -(1 << 512))
        return self.data[_index(i, len(self.data))]

    def store(self, i, value):
        _exact_int(i, "i", 1 << 512, -(1 << 512))
        if type(value) is bool or type(value) is float or (isinstance(value, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(value) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("value must be exact")
        self.data[_index(i, len(self.data))] = value


def _u32(value):
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    return _exact(value, "key/tiebreak dword")


def less_than(a, b, key, tiebreak):
    """The 0x5d4a830 predicate: 1 exactly when key(a) < key(b),
    0 when key(a) > key(b), comparing the keys as unsigned 32-bit
    patterns (`cmp %edx,%r12d` / `jb`); on equal key patterns bit
    31 of the 32-bit tiebreak(a, b) decides (`shr $0x1f,%eax`)."""
    if type(a) is bool or type(a) is float or (isinstance(a, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(a) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("a must be exact")
    if type(b) is bool or type(b) is float or (isinstance(b, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(b) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("b must be exact")
    _exact_callable(key, "key")
    _exact_callable(tiebreak, "tiebreak")
    ka, kb = _u32(key(a)), _u32(key(b))
    if ka < kb:
        return 1
    if ka > kb:
        return 0
    return (_u32(tiebreak(a, b)) >> 31) & 1


def swap_elements(container, i, j):
    """The 0x5d496d0 element swap, across either addressing kind."""
    _exact_obj(container, "container")
    _exact_int(i, "i", 1 << 512, -(1 << 512))
    _exact_int(j, "j", 1 << 512, -(1 << 512))
    a, b = container.slot(i), container.slot(j)
    container.store(i, b)
    container.store(j, a)


def median_to_first(container, lo, hi, key, tiebreak):
    """The 0x5d4c1c0 pivot selection: the libstdc++
    __move_median_to_first of (lo + 1, mid, hi - 1) into lo,
    using the less-than predicate exactly in the binary's order:
    comp(a, b); then comp(b, c) / comp(a, c) / comp(b, c) arms."""
    _exact_obj(container, "container")
    _exact_int(lo, "lo", 1 << 512, -(1 << 512))
    _exact_int(hi, "hi", 1 << 512, -(1 << 512))
    _exact_callable(key, "key")
    _exact_callable(tiebreak, "tiebreak")
    a, b, c = lo + 1, lo + (hi - lo) // 2, hi - 1
    if less_than(container.slot(a), container.slot(b), key, tiebreak):
        if less_than(container.slot(b), container.slot(c), key, tiebreak):
            swap_elements(container, lo, b)
        elif less_than(container.slot(a), container.slot(c), key, tiebreak):
            swap_elements(container, lo, c)
        else:
            swap_elements(container, lo, a)
    else:
        if less_than(container.slot(a), container.slot(c), key, tiebreak):
            swap_elements(container, lo, a)
        elif less_than(container.slot(b), container.slot(c), key, tiebreak):
            swap_elements(container, lo, c)
        else:
            swap_elements(container, lo, b)


def partition(container, lo, hi, key, tiebreak):
    """The 0x5d4c1c0 Hoare partition around the pivot now at lo
    (libstdc++ __unguarded_partition): the low cursor advances
    from lo + 1 while its element is less than the pivot, the
    high cursor retreats from hi - 1 while the pivot is less than
    its element, and the cursors' elements are swapped until they
    cross; returns the cut index."""
    _exact_obj(container, "container")
    _exact_int(lo, "lo", 1 << 512, -(1 << 512))
    _exact_int(hi, "hi", 1 << 512, -(1 << 512))
    _exact_callable(key, "key")
    _exact_callable(tiebreak, "tiebreak")
    pivot = container.slot(lo)
    i, j = lo + 1, hi
    while True:
        while less_than(container.slot(i), pivot, key, tiebreak):
            i += 1
        j -= 1
        while less_than(pivot, container.slot(j), key, tiebreak):
            j -= 1
        if i >= j:
            return i
        swap_elements(container, i, j)
        i += 1


def adjust_heap(container, first, hole, length, value, key, tiebreak):
    """The 0x5d4bce0 sift-down (__adjust_heap) over [first,
    first + length): the value starts in the hole (a relative
    index); the larger child (right child 2 * hole + 2 when it
    exists and beats the left) is moved up until the hole reaches
    a leaf, then the value is pushed back up to its place."""
    _exact_obj(container, "container")
    _exact_int(first, "first", 1 << 512, -(1 << 512))
    _exact_int(hole, "hole", 1 << 512, -(1 << 512))
    _exact_int(length, "length", 1 << 512, -(1 << 512))
    if type(value) is bool or type(value) is float or (isinstance(value, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(value) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("value must be exact")
    _exact_callable(key, "key")
    _exact_callable(tiebreak, "tiebreak")
    second_child = 2 * hole + 2
    top = hole
    while second_child < length:
        left = second_child - 1
        right = second_child
        if less_than(container.slot(first + right),
                     container.slot(first + left), key, tiebreak):
            second_child = left
        else:
            second_child = right
        container.store(first + hole,
                        container.slot(first + second_child))
        hole = second_child
        second_child = 2 * hole + 2
    if second_child == length:
        container.store(first + hole,
                        container.slot(first + second_child - 1))
        hole = second_child - 1
    # Push the value up from the hole (the 0x5d4bfc0 block), but
    # only as far as the hole it started in: above that point the
    # heap order already holds for this value, and later sift-downs
    # from higher nodes assume the subtree below them is a heap.
    while hole > top:
        parent = (hole - 1) // 2
        if less_than(value, container.slot(first + parent),
                     key, tiebreak):
            break
        container.store(first + hole,
                        container.slot(first + parent))
        hole = parent
    container.store(first + hole, value)


def heapsort(container, lo, hi, key, tiebreak):
    """The 0x5d4c1c0 depth-exhausted fallback: make_heap over
    [lo, hi) by sifting down from (n - 2) / 2 to 0, then sort_heap
    by repeatedly swapping the root with the last element and
    sifting the new root down over the shrinking range."""
    _exact_obj(container, "container")
    _exact_int(lo, "lo", 1 << 512, -(1 << 512))
    _exact_int(hi, "hi", 1 << 512, -(1 << 512))
    _exact_callable(key, "key")
    _exact_callable(tiebreak, "tiebreak")
    n = hi - lo
    if n <= 1:
        return
    for i in range((n - 2) // 2, -1, -1):
        adjust_heap(container, lo, i, n,
                    container.slot(lo + i), key, tiebreak)
    for end in range(n - 1, 0, -1):
        swap_elements(container, lo, lo + end)
        adjust_heap(container, lo, 0, end,
                    container.slot(lo), key, tiebreak)


def introsort_loop(container, lo, hi, depth, key, tiebreak):
    """The 0x5d4c1c0 loop: ranges of 16 or fewer are left for the
    insertion-sort tail; a zero depth falls back to heapsort;
    otherwise the median pivot is selected, the range is
    partitioned, the left half recurses and the right half is
    processed the same way (the binary tail-loops the right half;
    the model recurses, which orders the same way)."""
    _exact_obj(container, "container")
    _exact_int(lo, "lo", 1 << 512, -(1 << 512))
    _exact_int(hi, "hi", 1 << 512, -(1 << 512))
    _exact_int(depth, "depth", 1 << 512, -(1 << 512))
    _exact_callable(key, "key")
    _exact_callable(tiebreak, "tiebreak")
    while hi - lo > THRESHOLD:
        if depth == 0:
            heapsort(container, lo, hi, key, tiebreak)
            return
        depth -= 1
        median_to_first(container, lo, hi, key, tiebreak)
        cut = partition(container, lo, hi, key, tiebreak)
        introsort_loop(container, lo, cut, depth, key, tiebreak)
        lo = cut


def unguarded_linear_insert(container, index, key, tiebreak):
    """The 0x5d4b3f0 step: take the element at `index` and walk it
    down through the sorted prefix, shifting each larger element
    up one slot, until its place is found. The binary has no lower
    bound check: the caller (the insertion pass) only reaches this
    step when the element at lo is not greater than the value, so
    the walk stops at lo at the latest. The `hole > 0` guard here
    is a Python safety net that never triggers on that call path;
    it is not part of the pinned semantics."""
    _exact_obj(container, "container")
    _exact_int(index, "index", 1 << 512, -(1 << 512))
    _exact_callable(key, "key")
    _exact_callable(tiebreak, "tiebreak")
    value = container.slot(index)
    hole = index
    while hole > 0 and less_than(
            value, container.slot(hole - 1), key, tiebreak):
        container.store(hole, container.slot(hole - 1))
        hole -= 1
    container.store(hole, value)


def insertion_sort(container, lo, hi, key, tiebreak):
    """The 0x5d4ba10 pass (__insertion_sort): for each element
    past lo, if it is less than the element at lo the prefix is
    shifted right by one and it is stored at lo; otherwise the
    single-element insertion step finishes it."""
    _exact_obj(container, "container")
    _exact_int(lo, "lo", 1 << 512, -(1 << 512))
    _exact_int(hi, "hi", 1 << 512, -(1 << 512))
    _exact_callable(key, "key")
    _exact_callable(tiebreak, "tiebreak")
    for i in range(lo + 1, hi):
        if less_than(container.slot(i), container.slot(lo),
                     key, tiebreak):
            value = container.slot(i)
            for j in range(i, lo, -1):
                container.store(j, container.slot(j - 1))
            container.store(lo, value)
        else:
            unguarded_linear_insert(container, i, key, tiebreak)


def sort_entry(container, flag, key, tiebreak):
    """The 0x5d53470 entry: a nonzero flag byte (`test %dl,%dl`
    at 0x5d5348e, so only the low byte counts) or an empty range
    sorts nothing; otherwise the introsort loop runs with depth
    2 * floor(log2(n)), then the insertion-sort tail finishes the
    range (one pass when n <= 16, else a 16-element pass plus a
    linear insert per remaining element). Returns True when the
    sort ran."""
    _exact_obj(container, "container")
    if type(flag) not in (int, bool):
        raise ValueError("flag must be an exact flag")
    _exact_callable(key, "key")
    _exact_callable(tiebreak, "tiebreak")
    _exact_tables()
    count = len(container)
    if type(flag) is bool:
        flag = int(flag)
    if _exact(flag, "flag byte", 0xFF):
        return False
    if count == 0:
        return False
    introsort_loop(container, 0, count, depth_limit(count),
                   key, tiebreak)
    if count <= THRESHOLD:
        insertion_sort(container, 0, count, key, tiebreak)
    else:
        insertion_sort(container, 0, THRESHOLD, key, tiebreak)
        for i in range(THRESHOLD, count):
            unguarded_linear_insert(container, i, key, tiebreak)
    return True
