"""Model of node #115's BlockBasedTableFactory copy tail (RE-001).

Pins the behaviour of the 0x60db710 copy routine after the
deterministic prefix (pinned in PR #3254) and the record-vector
registration (pinned in PR #3257): how the role map at
factory+0xa8 is populated from the source, which role the tail
looks up, and what shared holder it builds at factory+0x118 /
+0x120 when the looked-up entry is still 0.

Established in
research/work-items/RE-001-table-factory-role9-115/.

The factory object is 0x260 bytes (vtable
rocksdb::BlockBasedTableFactory at 0x64d39b8). Its role map is
a std::map<int, int>: 0x28-byte nodes (color +0x00, parent
+0x08, left +0x10, right +0x18, key int +0x20, value int
+0x24), header at +0xa8 (color +0xa8, root +0xb0, leftmost
+0xb8, rightmost +0xc0, count +0xc8). The copy populates the
destination map by a deep structural copy of the source tree
(0x60d7fb0, libstdc++ _Rb_tree::_M_copy: same entries, same
colors, same shape, independent nodes), then runs
map::at(9): lower_bound(9) must land on a node whose key is
exactly 9, else std::out_of_range("map::at") is thrown (the
literal is pinned at 0x4408a7; an empty map throws too, since
the root is null).

When the role-9 entry exists, the build is gated twice: the
factory's shared_ptr at +0x58 must be non-null, and the
role-9 value must be 0 (the mapped int is used as a presence
flag: 0 means no manager built for this role yet). When both
hold, the copy builds a fresh shared holder:

* A 0x78-byte _Sp_counted_ptr_inplace control block O78
  (vtable 0x64d3a80, typeinfo
  std::_Sp_counted_ptr_inplace<rocksdb::
  CacheReservationManagerImpl<rocksdb::CacheEntryRole::9>,
  ...>) holding the 0x68-byte CacheReservationManagerImpl
  object in place at +0x10 (vtable 0x64ca1b0). The impl is
  built by 0x5db8800 from a copy of the factory's +0x58
  shared_ptr (stored at impl+0x18, its control addref'd),
  flag byte 0 at impl+0x28, the rest zeroed. The impl
  derives from enable_shared_from_this: its weak_ptr at
  impl+0x08/+0x10 is set to {&impl, O78}, which raises
  O78's weak count from 1 to 2 (use stays 1).
* A 0x50-byte rocksdb::ConcurrentCacheReservationManager
  object O50 (vtable 0x64c9a50), zeroed except for the
  shared_ptr to the impl at +0x40 (ptr &impl) / +0x48
  (control O78). The manager is also
  enable_shared_from_this: its weak_ptr at +0x08/+0x10 is
  set to {&O50, O18}.
* A 0x18-byte _Sp_counted_ptr control block O18 (vtable
  0x64c9c70, typeinfo std::_Sp_counted_ptr<rocksdb::
  ConcurrentCacheReservationManager*, ...>) with refcounts
  {use=1, weak=2} and _M_ptr O50 at +0x10. The factory's
  +0x118/+0x120 shared_ptr is installed as {O50, O18};
  a previous holder, if any, is released first.

Both control blocks start with the refcount pair {use=1,
weak=1} loaded as one 8-byte constant (0x100000001) from
.rodata at 0x459b20. The release helper 0x5d350c0 models
shared release: when the pair is exactly {1,1} it destroys
immediately (vtable slot 2 then slot 3, counts to 0);
otherwise it decrements the use count and, when the old
use count was 1, runs the destroy dispatch 0x5d35070
(vtable slot 2, then decrements the weak count and calls
vtable slot 3 when the old weak count was 1).

The pointee type of the factory's +0x58 shared_ptr is not
pinned by this packet (it is copied structurally); neither
is which code inserts role entries into a source factory's
map. Both are recorded as unknowns in the packet README.
"""

DIGEST = "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"

FACTORY_SIZE = 0x260
MANAGER_SIZE = 0x50
IMPL_SIZE = 0x68
CTRL_INPLACE_SIZE = 0x78
CTRL_SIZE = 0x18
NODE_SIZE = 0x28

VTABLE_FACTORY = 0x64D39B8
VTABLE_MANAGER = 0x64C9A50
VTABLE_IMPL = 0x64CA1B0
VTABLE_CTRL_INPLACE_IMPL = 0x64D3A80
VTABLE_CTRL_MANAGER = 0x64C9C70

ROLE = 9
MAP_AT_MESSAGE = "map::at"
REFCOUNT_INIT = (1, 1)  # {use=1, weak=1} as one qword 0x100000001
REFCOUNT_INIT_QWORD = 0x100000001

# Installed entries of the five vtable groups, from the RELATIVE
# records in relocations.txt: {slot offset from the stored vptr
# (in bytes; -8 is the typeinfo-pointer slot): installed addend}.
# An entry whose addend is a .data.rel.ro / .rodata address (not
# a .text function) is recorded as-is: the file does not say
# whether that slot is a function, a secondary-vtable header or
# a data pointer, so no claim is made here. Offsets with no
# RELATIVE record are absent (their file value is not recovered).
VTABLE_SLOTS = {
    VTABLE_FACTORY: {
        -8: 0x64D3830,
        0x00: 0x60B2270, 0x08: 0x60B25E0, 0x10: 0x609D760,
        0x18: 0x609DC40, 0x20: 0x60DA1F0, 0x28: 0x60DB570,
        0x30: 0x60D8B10, 0x38: 0x60D74E0, 0x40: 0x60956F0,
        0x48: 0x609D0E0, 0x50: 0x60D7D20, 0x58: 0x6095710,
        0x60: 0x609DE80, 0x68: 0x609D980, 0x70: 0x60B1D90,
        0x78: 0x5D32A30, 0x80: 0x5D2E770, 0x88: 0x5D2CA00,
        0x90: 0x5D2CA10, 0x98: 0x5D44FF0, 0xA0: 0x60DAE50,
        0xA8: 0x60D6580, 0xB0: 0x60D6260,
    },
    VTABLE_CTRL_INPLACE_IMPL: {
        -8: 0x64D3978,
        0x00: 0x60D6500, 0x08: 0x60D6550, 0x10: 0x60D6510,
        0x18: 0x60D7350, 0x20: 0x60D70C0, 0x30: 0x64D3990,
        0x38: 0x60D64C0, 0x40: 0x60D6530, 0x48: 0x60D64D0,
        0x50: 0x60D6540, 0x58: 0x60D64F0, 0x68: 0x979D80,
        0x70: 0x64C8238,
    },
    VTABLE_MANAGER: {
        -8: 0x64C98D8,
        0x00: 0x5D8D560, 0x08: 0x5D8D660, 0x10: 0x5D8AEE0,
        0x18: 0x5D8A980, 0x20: 0x5D8D970, 0x28: 0x5D8A050,
        0x30: 0x5D8A600, 0x40: 0x64C9930, 0x48: 0x5D8D4F0,
        0x50: 0x5D8D520, 0x58: 0x5D897D0, 0x60: 0x5D895A0,
        0x70: 0x64C9948,
    },
    VTABLE_CTRL_MANAGER: {
        -8: 0x64C99F0,
        0x00: 0x5D896C0, 0x08: 0x5D89790, 0x10: 0x5D8D6E0,
        0x18: 0x5D897A0, 0x20: 0x5D89700, 0x30: 0x64C9A08,
        0x38: 0x5D896B0, 0x40: 0x5D89770, 0x48: 0x5D896D0,
        0x50: 0x5D89780, 0x58: 0x5D896F0, 0x68: 0x96DB60,
        0x78: 0x64C9CD0,
    },
    VTABLE_IMPL: {
        -8: 0x64C9FC0,
        0x00: 0x5DB9AE0, 0x08: 0x5DB9CC0, 0x10: 0x5DBD440,
        0x18: 0x5DB8680, 0x20: 0x5DBA9A0, 0x28: 0x5DB87A0,
        0x30: 0x5DB86A0, 0x40: 0x64C9FF8, 0x48: 0x5DBD4F0,
    },
}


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
    _exact_int(CTRL_INPLACE_SIZE, "ctrl inplace size", 1 << 512, -(1 << 512))
    _exact_int(CTRL_SIZE, "ctrl size", 1 << 512, -(1 << 512))
    _exact_str(DIGEST, "digest")
    _exact_int(FACTORY_SIZE, "factory size", 1 << 512, -(1 << 512))
    _exact_int(IMPL_SIZE, "impl size", 1 << 512, -(1 << 512))
    _exact_int(MANAGER_SIZE, "manager size", 1 << 512, -(1 << 512))
    _exact_str(MAP_AT_MESSAGE, "map at message")
    _exact_int(NODE_SIZE, "node size", 1 << 512, -(1 << 512))
    _exact_tuple(REFCOUNT_INIT, "refcount init")
    _exact_pinned(REFCOUNT_INIT, "refcount init")
    _exact_int(REFCOUNT_INIT_QWORD, "refcount init qword", 1 << 512, -(1 << 512))
    _exact_int(ROLE, "role", 1 << 512, -(1 << 512))
    _exact_int(VTABLE_CTRL_INPLACE_IMPL, "vtable ctrl inplace impl", 1 << 512, -(1 << 512))
    _exact_int(VTABLE_CTRL_MANAGER, "vtable ctrl manager", 1 << 512, -(1 << 512))
    _exact_int(VTABLE_FACTORY, "vtable factory", 1 << 512, -(1 << 512))
    _exact_int(VTABLE_IMPL, "vtable impl", 1 << 512, -(1 << 512))
    _exact_int(VTABLE_MANAGER, "vtable manager", 1 << 512, -(1 << 512))
    _exact_dict(VTABLE_SLOTS, "vtable slots")
    _exact_pinned(VTABLE_SLOTS, "vtable slots")

def _exact(value, name, mask=(1 << 64) - 1):
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    _exact_str(name, "name")
    _exact_int(mask, "mask", 1 << 512, -(1 << 512))
    # A native field read exactly: bool/float spellings never
    # alias, wide values wrap to the field width.
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value & mask


def _signed(value, name, bits=32):
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    _exact_str(name, "name")
    _exact_int(bits, "bits", 1 << 512, -(1 << 512))
    value = _exact(value, name, (1 << bits) - 1)
    return value - (1 << bits) if value >= (1 << (bits - 1)) else value


class OutOfRangeError(Exception):
    """Models std::out_of_range thrown by std::map::at."""


class ControlBlock:
    """One refcount pair {use, weak} with a vtable.

    Models the _Sp_counted_base header (vtable +0x00, use
    count +0x08, weak count +0x0c) shared by the in-place
    control block O78 and the separate control block O18.
    """

    def __init__(self, vtable):
        if type(vtable) is bool or type(vtable) is float or (isinstance(vtable, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(vtable) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("vtable must be exact")
        self.vtable = _exact(vtable, "vtable")
        self.use, self.weak = REFCOUNT_INIT
        self.destroyed = False  # vtable slot 2 (dispose) ran
        self.deleted = False  # vtable slot 3 (delete) ran

    def _counts(self):
        # Counts are signed dwords; a non-positive count refuses
        # before any dispose/delete side effect.
        use = _signed(self.use, "use count")
        weak = _signed(self.weak, "weak count")
        if use < 0 or weak < 0:
            raise ValueError("refcounts must not be negative")
        if use > 0 and weak == 0:
            # A live shared owner implies a weak count of >= 1.
            raise ValueError("live use count with zero weak count")
        return use, weak

    def addref_use(self):
        use, _weak = self._counts()
        self.use = _signed(use + 1, "use count")

    def addref_weak(self):
        _use, weak = self._counts()
        self.weak = _signed(weak + 1, "weak count")

    def _dispose(self):
        self.destroyed = True

    def _delete(self):
        self.deleted = True


def release(control):
    """Model of the shared-release helper 0x5d350c0.

    When the pair is exactly {1,1} the object is destroyed
    at once (dispose, then delete; both counts go to 0).
    Otherwise the use count is decremented; when the old use
    count was 1 the destroy dispatch 0x5d35070 runs: dispose,
    then the weak count is decremented and delete runs when
    the old weak count was 1.
    """
    if type(control) is bool or type(control) is float or (isinstance(control, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(control) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("control must be exact")
    if not isinstance(control, ControlBlock):
        raise ValueError("control must be a ControlBlock")
    use, weak = control._counts()
    if use == 0:
        raise ValueError("release of a zero use count")
    if (use, weak) == (1, 1):
        control.use, control.weak = 0, 0
        control._dispose()
        control._delete()
        return "destroyed"
    control.use = use - 1
    if use == 1:
        control._dispose()
        control.weak = weak - 1
        if weak == 1:
            control._delete()
            return "destroyed"
        return "disposed"
    return "released"


class SharedPtr:
    """A {ptr, control} pair; copying addrefs the control."""

    def __init__(self, ptr, control):
        if type(ptr) is bool or type(ptr) is float or (isinstance(ptr, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(ptr) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("ptr must be exact")
        if type(control) is bool or type(control) is float or (isinstance(control, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(control) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("control must be exact")
        if (ptr is None) != (control is None):
            raise ValueError("shared_ptr pair must be both set or empty")
        if control is not None and not isinstance(control, ControlBlock):
            raise ValueError("control must be a ControlBlock")
        self.ptr = ptr
        self.control = control

    def copy(self):
        # Validate the pair before addref, so a mutated slot
        # refuses without bumping the count.
        if (self.ptr is None) != (self.control is None):
            raise ValueError("shared_ptr pair must be both set or empty")
        if self.control is None:
            return SharedPtr(None, None)
        if not isinstance(self.control, ControlBlock):
            raise ValueError("control must be a ControlBlock")
        self.control.addref_use()
        return SharedPtr(self.ptr, self.control)

    def release(self):
        # Releasing resets the slot, so a second release is a
        # no-op instead of a second decrement.
        control, self.ptr, self.control = self.control, None, None
        if control is not None:
            release(control)

    def is_null(self):
        return self.ptr is None


class WeakPtr:
    """A {ptr, control} weak reference; creating one addrefs weak."""

    def __init__(self, ptr, control):
        if type(ptr) is bool or type(ptr) is float or (isinstance(ptr, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(ptr) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("ptr must be exact")
        if type(control) is bool or type(control) is float or (isinstance(control, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(control) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("control must be exact")
        if (ptr is None) != (control is None):
            raise ValueError("weak_ptr pair must be both set or empty")
        if control is not None and not isinstance(control, ControlBlock):
            raise ValueError("control must be a ControlBlock")
        self.ptr = ptr
        self.control = control
        if control is not None:
            control.addref_weak()


class RoleMap:
    """A std::map<int, int> (0x28-byte nodes, key +0x20,
    value +0x24), modelled as a sorted dict."""

    def __init__(self, entries=None):
        if entries is not None:
            _exact_dict(entries, "entries")
        # Keys/values are signed dwords (map<int, int>); snapshot
        # and validate every entry before storing any.
        snapshot = {}
        for key, value in dict(entries or {}).items():
            signed_key = _signed(key, "map key")
            if signed_key in snapshot:
                raise ValueError(
                    "map keys collide at native width")
            snapshot[signed_key] = _signed(value, "map value")
        self.entries = snapshot

    def clone(self):
        """Deep copy (_M_copy): same entries, independent nodes."""
        return RoleMap(self.entries)

    def lower_bound(self, key):
        """First key >= key, or None (the header sentinel)."""
        _exact_int(key, "key", 1 << 512, -(1 << 512))
        key = _signed(key, "map key")
        entries = RoleMap(self.entries).entries
        for cand in sorted(entries):
            if cand >= key:
                return cand
        return None

    def at(self, key):
        """std::map::at: lower_bound must land exactly on key."""
        _exact_int(key, "key", 1 << 512, -(1 << 512))
        key = _signed(key, "map key")
        cand = self.lower_bound(key)
        if cand is None or cand != key:
            raise OutOfRangeError(MAP_AT_MESSAGE)
        return _signed(self.entries[cand], "map value")


class CacheReservationManagerImpl:
    """The 0x68-byte impl object built by 0x5db8800.

    vtable 0x64ca1b0 at +0x00; weak_ptr to itself at +0x08;
    a copy of the factory's +0x58 shared_ptr at +0x18; flag
    byte 0 at +0x28; the rest zeroed.
    """

    def __init__(self, cache_shared):
        if type(cache_shared) is bool or type(cache_shared) is float or (isinstance(cache_shared, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(cache_shared) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("cache_shared must be exact")
        if not isinstance(cache_shared, SharedPtr):
            raise ValueError("cache_shared must be a SharedPtr copy")
        self.vtable = VTABLE_IMPL
        self.size = IMPL_SIZE
        self.weak_this = None  # set by the holder build
        self.cache_shared = cache_shared  # SharedPtr copy (addref'd)
        self.flag = 0


class ConcurrentCacheReservationManager:
    """The 0x50-byte manager object O50.

    vtable 0x64c9a50 at +0x00; weak_ptr to itself at +0x08;
    zeros +0x18..+0x40; shared_ptr to the impl at +0x40.
    """

    def __init__(self):
        self.vtable = VTABLE_MANAGER
        self.size = MANAGER_SIZE
        self.weak_this = None  # set by the holder build
        self.impl_shared = None  # SharedPtr to the impl


class BlockBasedTableFactory:
    """The 0x260-byte factory object copied by 0x60db710.

    vtable 0x64d39b8 at +0x00; shared_ptr at +0x58 (copied
    from the source); role map at +0xa8; shared_ptr holder
    at +0x118 (ptr) / +0x120 (control).
    """

    def __init__(self):
        self.vtable = VTABLE_FACTORY
        self.size = FACTORY_SIZE
        self.cache_shared = None  # SharedPtr or None
        self.role_map = RoleMap()
        self.holder = None  # SharedPtr or None


def _build_holder(factory):
    """Build the role-9 holder and install it at +0x118/+0x120.

    Mirrors the 0x60dbac0 path in table_init.txt: the impl
    control block O78 (in-place, vtable 0x64d3a80), the
    manager O50, and the manager control block O18 (vtable
    0x64c9c70). Each control block starts at {use=1, weak=1};
    each object's weak_ptr to itself raises its control
    block's weak count to 2. The impl holds a copy of the
    factory's +0x58 shared_ptr (one extra use reference on
    its control); the manager holds the impl shared_ptr
    (taking over O78's initial use reference); the factory
    holder takes over O18's initial use reference.
    """
    if type(factory) is bool or type(factory) is float or (isinstance(factory, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(factory) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("factory must be exact")
    # Cache and previous holder validate before any addref or
    # install, so a refused build mutates no counts.
    if not isinstance(factory.cache_shared, SharedPtr) \
            or factory.cache_shared.is_null():
        raise ValueError("holder build needs a non-null cache shared_ptr")
    if factory.cache_shared.control._counts()[0] == 0:
        raise ValueError("cache shared_ptr has zero use count")
    old = factory.holder
    if old is not None:
        if not isinstance(old, SharedPtr):
            raise ValueError("holder must be a SharedPtr or None")
        if old.control is not None:
            if old.control._counts()[0] == 0:
                raise ValueError("previous holder has zero use count")
    ctrl_impl = ControlBlock(VTABLE_CTRL_INPLACE_IMPL)
    impl = CacheReservationManagerImpl(factory.cache_shared.copy())
    impl.weak_this = WeakPtr(impl, ctrl_impl)
    manager = ConcurrentCacheReservationManager()
    manager.impl_shared = SharedPtr(impl, ctrl_impl)
    manager.weak_this = WeakPtr(manager, ControlBlock(VTABLE_CTRL_MANAGER))
    ctrl_manager = manager.weak_this.control
    factory.holder = SharedPtr(manager, ctrl_manager)
    if old is not None:
        old.release()
    return factory.holder


def copy_factory(src):
    """Model of the 0x60db710 copy tail (table_init.txt).

    Deep-copies the source role map, runs map::at(9), and
    builds the role-9 holder when the factory's +0x58
    shared_ptr is non-null and the role-9 value is 0. The
    prefix field copies and the record registration are
    modelled in PRs #3254 and #3257 respectively.
    """
    if type(src) is bool or type(src) is float or (isinstance(src, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(src) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("src must be exact")
    _exact_tables()
    if not isinstance(src, BlockBasedTableFactory):
        raise ValueError("src must be a BlockBasedTableFactory")
    if not isinstance(src.role_map, RoleMap):
        raise ValueError("src role_map must be a RoleMap")
    if src.cache_shared is not None \
            and not isinstance(src.cache_shared, SharedPtr):
        raise ValueError("src cache_shared must be a SharedPtr or None")
    dst = BlockBasedTableFactory()
    dst.cache_shared = src.cache_shared
    dst.role_map = src.role_map.clone()
    value = dst.role_map.at(ROLE)
    if dst.cache_shared is None or dst.cache_shared.is_null():
        return dst
    if value != 0:
        return dst
    _build_holder(dst)
    return dst
