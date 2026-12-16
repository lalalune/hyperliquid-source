"""Model of node #115 selector dispatch 0x5f6a820 (RE-001).

The dispatch is the callee the index selector 0x5f6c2a0 tail-jumps to
(the selector is pinned by the RE-001 later-group predicate item; this
item pins the dispatch body itself). It answers, for one level-files
brief and one user-key range, whether any file in the brief overlaps
the range: 1 means some file overlaps, 0 means none does (one arm-B
sub-case returns the flag itself, see below).

Native arguments, mirrored here:
  flag     -- sil: 0 selects the linear-scan arm; any nonzero value
              selects the find arm.
  count    -- the qword at brief+0 (re-read at every loop bound check
              in the native code; the model treats it as stable across
              one call, as the sibling models do).
  entries  -- the file array at brief+8; entry i is 80 bytes. Only two
              key fields are read, each a (data, size) pair: key A at
              entry+0x30/+0x38 and key B at entry+0x40/+0x48. A key's
              compared form is the user slice (data, size - 8) with
              wrapping 64-bit subtraction.
  smallest -- rcx: pointer to the range-start slice (data, length),
              or None for a null pointer.
  largest  -- r8: pointer to the range-end slice (data, length),
              or None for a null pointer.
  compare  -- oracle(a, b) -> int for two slice values (data, length).
              The native code reaches one of two callees (a fast route
              through the sub-object at comparator+0x20 when the user
              comparator's vtable slot +0xd0 holds the adapter thunk
              0x5d48410, else that slot itself with arguments
              (comparator, a, 1, b, 1)); both compute the same
              comparison, so the model takes the result as one oracle
              input, exactly the stance the sibling items take for
              their callees.
  find     -- oracle(built) -> int, used only on the find arm with a
              non-null range start. built is the exact byte string the
              native key builder produces (see _build); the returned
              value is taken at 32 bits and zero-extended, as the
              native code does.

Raises LengthError when the key builder's capacity guard trips
(a slice length above 0x3fffffffffffffff minus the current size).
"""

MASK32 = (1 << 32) - 1
MASK64 = (1 << 64) - 1

FOOTER_PACKED = 0x00FFFFFFFFFFFFFF  # 0x5f6a951, stored at record+0x10
FOOTER_TAG = 0x16               # byte the caller loads from rodata 0x9702ab
STRING_MAX = 0x3FFFFFFFFFFFFFFF  # the builder's capacity constant


class LengthError(Exception):
    """The key builder's length guard tripped (native: length_error)."""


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
    _exact_int(FOOTER_PACKED, "footer packed", 1 << 512, -(1 << 512))
    _exact_int(FOOTER_TAG, "footer tag", 1 << 512, -(1 << 512))
    _exact_int(MASK32, "mask32", 1 << 512, -(1 << 512))
    _exact_int(MASK64, "mask64", 1 << 512, -(1 << 512))
    _exact_int(STRING_MAX, "string max", 1 << 512, -(1 << 512))

def _exact(value, name, mask):
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    _exact_str(name, "name")
    _exact_int(mask, "mask", 1 << 512, -(1 << 512))
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError("%s must be an integer" % name)
    return value & mask


def user_slice(key):
    """(data, size) entry key -> compared slice (data, size - 8 wrapping)."""
    _exact_tuple(key, "key")
    _exact_tables()
    data, size = key
    # Entry key sizes are qwords (+0x38/+0x48).
    return (data, (_exact(size, "entry key size", MASK64) - 8) & MASK64)


def _slice(value):
    if value is not None:
        _exact_tuple(value, "value")
    if value is None:
        return None
    data, length = value
    if isinstance(length, bool) or not isinstance(length, int):
        raise ValueError("slice length must be an integer")
    # Slice lengths are qwords.
    return (data, length & MASK64)


def _build(smallest):
    _exact_tuple(smallest, "smallest")
    _exact_tables()
    data, length = _slice(smallest)
    if length > STRING_MAX:
        raise LengthError("slice length above builder capacity")
    if length > len(data):
        raise ValueError("slice length exceeds the supplied data")
    built = data[:length]
    footer = ((FOOTER_PACKED << 8) | FOOTER_TAG) & MASK64
    if 8 > STRING_MAX - len(built):
        raise LengthError("footer above builder capacity")
    return built + footer.to_bytes(8, "little")


class SelectorDispatch:
    def __init__(self, flag, count, entries, smallest, largest,
                 compare, find):
        """flag: esi (low byte selects the arm); count: brief+0 qword; entries: list
        of ((a_data, a_size), (b_data, b_size)); smallest/largest:
        (data, length) slice values or None; compare: oracle(a, b)->int;
        find: oracle(built_bytes)->int."""
        _exact_int(flag, "flag", 1 << 512, -(1 << 512))
        _exact_int(count, "count", 1 << 512, -(1 << 512))
        _exact_list(entries, "entries")
        if type(smallest) is bool or type(smallest) is float or (isinstance(smallest, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(smallest) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("smallest must be exact")
        if type(largest) is bool or type(largest) is float or (isinstance(largest, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(largest) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("largest must be exact")
        if type(compare) is bool or type(compare) is float or (isinstance(compare, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(compare) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("compare must be exact")
        if type(find) is bool or type(find) is float or (isinstance(find, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(find) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("find must be exact")
        # flag (esi) and count (the qword at brief+0) are read in
        # run(), at dword/qword width respectively; storing them raw
        # keeps construction from validating before the native read.
        self.flag = flag
        self.count = count
        self.entries = list(entries)
        # Slice lengths are read (and masked) only by the arm that
        # actually reads each slice; storing them raw keeps a
        # malformed length on an unread slice from raising here,
        # matching the native read order.
        self.smallest = smallest
        self.largest = largest
        self.compare = compare
        self.find = find

    def _compare(self, left, right):
        _exact_tuple(left, "left")
        _exact_tuple(right, "right")
        # test eax and the sign-bit extraction at 0x5f6aa1d use
        # the signed low dword of the comparator result.
        result = _exact(self.compare(left, right), "compare result", MASK32)
        return result - (1 << 32) if result & (1 << 31) else result

    def _entry(self, index):
        _exact_int(index, "index", 1 << 512, -(1 << 512))
        if index < 0 or index >= len(self.entries):
            raise ValueError("entry index out of range: %d" % index)
        return self.entries[index]

    def _scan_arm(self):
        # sil == 0; count > 0 already established by run().
        if self.smallest is None:
            return self._null_start_arm()
        smallest = _slice(self.smallest)
        index = 0
        while True:
            key_a, key_b = self._entry(index)
            if self._compare(smallest, user_slice(key_b)) <= 0:
                if self.largest is None:
                    return 1
                if self._compare(_slice(self.largest),
                                 user_slice(key_a)) >= 0:
                    return 1
            index += 1
            if index >= self.count:
                return 0

    def _null_start_arm(self):
        # sil == 0, count > 0, smallest is null.
        if self.largest is None:
            return 1
        largest = _slice(self.largest)
        index = 0
        while True:
            key_a, _key_b = self._entry(index)
            if self._compare(largest, user_slice(key_a)) >= 0:
                return 1
            index += 1
            if index >= self.count:
                return 0

    def _find_arm(self):
        if self.smallest is None:
            index = 0
        else:
            built = _build(self.smallest)
            index = _exact(self.find(built), "find result", MASK32)
        self.count = _exact(self.count, "count", MASK64)
        if index >= self.count:
            return 0
        if self.largest is None:
            return self.flag
        key_a, _key_b = self._entry(index)
        result = self._compare(_slice(self.largest), user_slice(key_a))
        return 1 if result >= 0 else 0

    def run(self):
        self.flag = _exact(self.flag, "flag", MASK32)
        if self.flag & 0xff:
            return self._find_arm()
        self.count = _exact(self.count, "count", MASK64)
        if self.count == 0:
            return 0
        return self._scan_arm()
