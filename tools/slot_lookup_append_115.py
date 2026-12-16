"""Node #115 slot lookup with accumulator apply and group append.

Maps RE-001 windows 0x5f45cf0 (365 bytes), 0x5f6b620 (64 bytes) and
0x5f78060 (95 bytes) from the digest-verified node #115 binary
(work/hl-node-115.bin, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).

Lookup signature, in native argument order:

  lookup(slot_array, accumulator, element, index)

  slot_array   base of the slot array; slot = base + 112 * index, where
               index is the int32 argument sign-extended to 64 bits.
  accumulator  object carrying the +0xfb0/+0xfb8/+0xfc0 totals and the
               +0xa98 group array (24-byte entries, as in the
               element-rate pass of 0x5f6b660).
  element      record carrying the key at +0x8, +0x80, +0x88, +0xb0
               and the flag byte at +0xb5.
  index        int32 group/slot index.

Key rule: key = element+0x8 & 0x3fffffffffffffff. The mask is applied
once, up front, and every comparison in every stage uses the masked
key. The slot's mode flags decide which structure each stage reads;
the fields the lookup never reads (slot +0x20/+0x28/+0x30, and
+0x58..+0x70 past the last field) are unknown and not claimed.

Decision tree, stated literally:

  Stage 1/2 (selected by slot+0x18):
    - If slot+0x18 == 0: walk the chain headed at slot+0x10. Each
      node compares its +0x8 key with the masked key and links via
      its +0x0 qword. A key match runs the leaf. Exhausting the
      chain falls through to stage 3/list below.
    - If slot+0x18 != 0: bucket = masked key % slot+0x8 (count); the
      bucket entry is slot+0x0 (table)[bucket]. A null bucket entry
      falls through to stage 3/list. Otherwise walk the record
      chain: the first record's key is compared directly; each later
      record's key must first re-hash to the same bucket (key %
      count == bucket) or the walk falls through to stage 3/list,
      and a key match runs the leaf. (The wrapper's first qword is
      re-checked nonzero at 0x5f45da4 before the leaf tail-jump;
      in every reachable state it is the record just dereferenced,
      so a stage-2 key match always reaches the leaf.)

  Stage 3/list (selected by slot+0x50; reached on any stage 1/2 miss):
    - If slot+0x50 != 0: bucket = masked key % slot+0x40 (count);
      the bucket entry is slot+0x38 (table)[bucket]. A null bucket
      entry runs the append. Otherwise walk the record chain: the
      first record's key is compared directly; each later record's
      key must first re-hash to the same bucket or the walk runs
      the append, and a key match runs the owner test.
    - If slot+0x50 == 0: walk the list headed at slot+0x48. Each
      node compares its +0x8 key with the masked key and links via
      its +0x0 qword. A key match runs the owner test. Exhausting
      the list runs the append.
    - Owner test: if the matched record's +0x10 pointer is the
      element itself, run the append; otherwise run the leaf.

  Leaf (0x5f6b620, accumulator apply):
    - If element+0xb5 == 0, return without touching the accumulator.
    - Otherwise, all arithmetic wrapping at 64 bits:
        acc+0xfb0 = acc+0xfb0 + element+0x88 - element+0x80
        acc+0xfb8 = acc+0xfb8 - element+0x88
        acc+0xfc0 = acc+0xfc0 - 1

  Append (0x5f78060, group append):
    - group = accumulator+0xa98 entries [index] (24 bytes; +0x8 is
      the cursor, +0x10 the capacity end; +0x0 is never read here).
    - If cursor != capacity end: store the element at the cursor,
      advance the cursor by 8, and increment element+0xb0 by 1.
    - If cursor == capacity end: call the grow helper at 0x5d9ee20
      with (group entry, cursor, pointer to a slot holding the
      element) -- the callee is NOT modelled here, only its call
      site and arguments are recorded -- then increment
      element+0xb0 by 1. The model extends the capacity by the
      minimal amount that fits the append; the native grow amount
      is unknown and not claimed, so tests assert the appended
      items and the +0xb0 increment on the grow path, never the
      exact post-grow capacity.

A null table entry with a nonzero count, a zero count in a hash
stage, a negative or out-of-range index, or a missing field are
model guard errors, not native behaviors: the native code divides,
dereferences or reads those locations without a check.
"""

MASK64 = (1 << 64) - 1
KEY_MASK = 0x3FFFFFFFFFFFFFFF
SLOT_STRIDE = 112


class SlotLookupError(ValueError):
    """Guard error for inputs the native code would read, divide or
    dereference unchecked, plus the native divide-by-zero traps."""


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
    _exact_int(KEY_MASK, "key mask", 1 << 512, -(1 << 512))
    _exact_int(MASK64, "mask64", 1 << 512, -(1 << 512))
    _exact_int(SLOT_STRIDE, "slot stride", 1 << 512, -(1 << 512))

def _u64(value):
    if isinstance(value, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(value) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int, bool):
        raise ValueError("value must be exact")
    if type(value) is not int:
        raise SlotLookupError("qword field must be an integer")
    return value & MASK64


def _byte(value):
    if isinstance(value, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(value) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int, bool):
        raise ValueError("value must be exact")
    if type(value) is not int:
        raise SlotLookupError("byte field must be an integer")
    return value & 0xFF


def _signed32(value):
    if isinstance(value, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(value) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int, bool):
        raise ValueError("value must be exact")
    if type(value) is not int:
        raise SlotLookupError("index must be an integer")
    value &= 0xFFFFFFFF
    return value - (1 << 32) if value >= (1 << 31) else value


def make_element(key=0, lo=0, hi=0, ref=0, flag=0):
    """Build an element dict in the layout above.

    key is the raw +0x8 value (masked by the lookup itself); lo/hi
    are +0x80/+0x88; ref is +0xb0; flag is the +0xb5 byte.
    """
    if isinstance(key, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(key) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int, bool):
        raise ValueError("key must be exact")
    if isinstance(lo, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(lo) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int, bool):
        raise ValueError("lo must be exact")
    if isinstance(hi, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(hi) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int, bool):
        raise ValueError("hi must be exact")
    if isinstance(ref, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(ref) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int, bool):
        raise ValueError("ref must be exact")
    if isinstance(flag, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(flag) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int, bool):
        raise ValueError("flag must be exact")
    _exact_tables()
    return {
        "key": _u64(key),
        "lo": _u64(lo),
        "hi": _u64(hi),
        "ref": _u64(ref),
        "flag": _byte(flag),
    }


def make_slot(mode1=0, chain1=None, table1=None, count1=0,
              mode2=0, table2=None, count2=0, list2=None):
    """Build a slot dict in the layout above.

    chain1: list of keys (stage-1 chain, walk order).
    table1: dict bucket -> list of record keys (stage-2 chain), or
        None for a bucket entry to mean the null bucket entry.
    table2: dict bucket -> list of records {"key", "owner"}.
    list2: list of records {"key", "owner"} (secondary list).
    A record's "owner" is the element dict itself (identity compared
    with `is`) or any other object for a different owner.
    """
    if isinstance(mode1, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(mode1) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int, bool):
        raise ValueError("mode1 must be exact")
    if chain1 is not None:
        if type(chain1) not in (list, tuple):
            raise ValueError("chain1 must be an exact list or tuple")
    if table1 is not None:
        _exact_dict(table1, "table1")
    if isinstance(count1, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(count1) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int, bool):
        raise ValueError("count1 must be exact")
    if isinstance(mode2, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(mode2) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int, bool):
        raise ValueError("mode2 must be exact")
    if table2 is not None:
        _exact_dict(table2, "table2")
    if isinstance(count2, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(count2) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int, bool):
        raise ValueError("count2 must be exact")
    if list2 is not None:
        if type(list2) not in (list, tuple):
            raise ValueError("list2 must be an exact list or tuple")
    return {
        "mode1": _u64(mode1),
        "chain1": list(chain1) if chain1 is not None else [],
        "table1": dict(table1) if table1 is not None else {},
        "count1": _u64(count1),
        "mode2": _u64(mode2),
        "table2": dict(table2) if table2 is not None else {},
        "count2": _u64(count2),
        "list2": list(list2) if list2 is not None else [],
    }


def make_group(items=None, cap=None):
    """Build a group: items are the element dicts already stored, in
    cursor order; cap is the capacity end (number of element slots).
    """
    if items is not None:
        if type(items) not in (list, tuple):
            raise ValueError("items must be an exact list or tuple")
    if cap is not None:
        if isinstance(cap, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(cap) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int, bool):
            raise ValueError("cap must be exact")
    items = list(items) if items is not None else []
    return {"items": items, "cap": len(items) if cap is None else cap}


def make_accumulator(groups=None):
    """Build an accumulator dict (fb0/fb8/fc0 totals + groups)."""
    if groups is not None:
        if type(groups) not in (list, tuple):
            raise ValueError("groups must be an exact list or tuple")
    return {
        "fb0": 0,
        "fb8": 0,
        "fc0": 0,
        "groups": list(groups) if groups is not None else [],
    }


def _need(mapping, field):
    if type(mapping) is bool or type(mapping) is float or (isinstance(mapping, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(mapping) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("mapping must be exact")
    _exact_str(field, "field")
    if mapping is None or field not in mapping:
        raise SlotLookupError("missing field: %s" % field)
    return mapping[field]


def _leaf(acc, element):
    """The 0x5f6b620 accumulator apply; returns "leaf"."""
    _exact_dict(acc, "acc")
    _exact_dict(element, "element")
    if _byte(_need(element, "flag")) == 0:
        return "leaf"
    hi = _u64(_need(element, "hi"))
    lo = _u64(_need(element, "lo"))
    fb0 = _u64(_need(acc, "fb0"))
    fb8 = _u64(_need(acc, "fb8"))
    fc0 = _u64(_need(acc, "fc0"))
    acc["fb0"] = (fb0 + hi - lo) & MASK64
    acc["fb8"] = (fb8 - hi) & MASK64
    acc["fc0"] = (fc0 - 1) & MASK64
    return "leaf"


def _append(acc, element, index):
    """The 0x5f78060 group append; returns "append"."""
    _exact_dict(acc, "acc")
    _exact_dict(element, "element")
    if isinstance(index, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(index) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int, bool):
        raise ValueError("index must be exact")
    groups = _need(acc, "groups")
    if index >= len(groups):
        raise SlotLookupError("fewer supplied groups than index")
    group = groups[index]
    items = _need(group, "items")
    cap = _need(group, "cap")
    if type(cap) is not int:
        raise SlotLookupError("group capacity must be an integer")
    ref = _u64(_need(element, "ref"))
    if len(items) != 0 and len(items) > cap:
        raise SlotLookupError("group cursor past capacity end")
    if len(items) < cap:
        items.append(element)
    else:
        # Grow path: the native helper at 0x5d9ee20 is not modelled;
        # extend capacity by the minimal fitting amount (see module
        # docstring) and append.
        group["cap"] = len(items) + 1
        items.append(element)
    element["ref"] = (ref + 1) & MASK64
    return "append"


def _owner_test(acc, element, index, record):
    """Stage-3/list owner test: same element -> append, else leaf."""
    _exact_dict(acc, "acc")
    _exact_dict(element, "element")
    if isinstance(index, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(index) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int, bool):
        raise ValueError("index must be exact")
    _exact_dict(record, "record")
    if record.get("owner") is element:
        return _append(acc, element, index)
    return _leaf(acc, element)


def _stage3_or_list(slots, acc, element, index, key):
    """Stage 3/list resolution; returns "leaf" or "append"."""
    if type(slots) not in (list, tuple):
        raise ValueError("slots must be an exact list or tuple")
    _exact_dict(acc, "acc")
    _exact_dict(element, "element")
    if isinstance(index, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(index) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int, bool):
        raise ValueError("index must be exact")
    if isinstance(key, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(key) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int, bool):
        raise ValueError("key must be exact")
    slot = slots[index]
    mode2 = _u64(_need(slot, "mode2"))
    if mode2 != 0:
        count2 = _u64(_need(slot, "count2"))
        if count2 == 0:
            raise SlotLookupError(
                "native divide-by-zero: stage-3 count is zero")
        bucket = key % count2
        table2 = _need(slot, "table2")
        chain = table2.get(bucket)
        if chain is None:
            return _append(acc, element, index)
        if not chain:
            raise SlotLookupError(
                "stage-3 bucket entry non-null but chain empty")
        if _u64(_need(chain[0], "key")) == key:
            return _owner_test(acc, element, index, chain[0])
        for record in chain[1:]:
            rkey = _u64(_need(record, "key"))
            if rkey % count2 != bucket:
                return _append(acc, element, index)
            if rkey == key:
                return _owner_test(acc, element, index, record)
        return _append(acc, element, index)
    for record in _need(slot, "list2"):
        if _u64(_need(record, "key")) == key:
            return _owner_test(acc, element, index, record)
    return _append(acc, element, index)


def slot_lookup(slots, acc, element, index):
    """Run the lookup; returns "leaf" or "append" (which terminal ran).

    slots is the slot-array list; acc and element are dicts in the
    layouts above; index is the int32 index argument.
    """
    if type(slots) not in (list, tuple):
        raise ValueError("slots must be an exact list or tuple")
    _exact_dict(acc, "acc")
    _exact_dict(element, "element")
    if isinstance(index, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(index) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int, bool):
        raise ValueError("index must be exact")
    _exact_tables()
    index = _signed32(index)
    if index < 0 or index >= len(slots):
        raise SlotLookupError("index out of range: %d" % index)
    slot = slots[index]
    key = _u64(_need(element, "key")) & KEY_MASK
    mode1 = _u64(_need(slot, "mode1"))
    if mode1 == 0:
        for ckey in _need(slot, "chain1"):
            if _u64(ckey) == key:
                return _leaf(acc, element)
        return _stage3_or_list(slots, acc, element, index, key)
    count1 = _u64(_need(slot, "count1"))
    if count1 == 0:
        raise SlotLookupError("native divide-by-zero: stage-2 count is zero")
    bucket = key % count1
    table1 = _need(slot, "table1")
    chain = table1.get(bucket)
    if chain is None:
        return _stage3_or_list(slots, acc, element, index, key)
    if not chain:
        raise SlotLookupError("stage-2 bucket entry non-null but chain empty")
    if _u64(chain[0]) == key:
        return _leaf(acc, element)
    for ckey in chain[1:]:
        ckey = _u64(ckey)
        if ckey % count1 != bucket:
            return _stage3_or_list(slots, acc, element, index, key)
        if ckey == key:
            return _leaf(acc, element)
    return _stage3_or_list(slots, acc, element, index, key)
