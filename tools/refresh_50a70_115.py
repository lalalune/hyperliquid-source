"""Model of node #115 routine 0x5d50a70: refresh one destination
from one source.

Pinned from the digest-verified node #115 binary
(SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).

The routine takes two arguments: a destination pointer in rdi and
a source pointer in rsi, and returns the destination pointer.
End to end, in order:

1. Enter: call 0x606ca40 with source +0x700. The callee is
   opaque; only its argument is pinned.
2. Counter: the dword at source +0x1938 decides the path:
   - if it is non-zero at entry, increment it by 1 and skip
     the refresh sequence;
   - if it is zero at entry, build the refresh sequence below,
     then re-read the counter: if it still reads 0, refresh
     the +0x1930 pointer (see step 3), then increment the
     counter by 1 exactly once.
3. Refresh sequence (slow path only): two 0x100-byte record
   temps are initialized on the stack (temp1 at rsp +0x10,
   temp2 at rsp +0x110) with qword +0x08 = 0x400000000,
   qword +0x50 = 0x100, qword +0x60 = 0x00ffffffffffffff, and
   every other initialized slot zero; the range +0x88..+0xef
   of each temp is NOT written by the initializer. Then:
   - call 0x5fcbf90 with (source +0xd40, temp1, source +0x700);
   - if the byte at source +0x17b0 is non-zero, also call
     0x5fcbf90 with (source +0xf50, temp2, source +0x700);
   - if the counter still reads 0, call 0x5fc9520 with
     (out slot, source +0x1100); the new pointer it writes
     into the out slot replaces source +0x1930, the out slot
     is zeroed, the old +0x1930 pointer is disposed of (see
     step 4), and the zeroed out slot is disposed of again
     (a no-op);
   - increment the counter by 1;
   - if the +0x17b0 byte is non-zero, call 0x5fcbda0 with
     (source +0xf50, temp2);
   - call 0x5fcbda0 with (source +0xd40, temp1);
   - call the record teardown 0x5d509c0 on temp2, then on
     temp1 (a freshly initialized temp tears down to nothing:
     its +0x50 flag byte is 0 and its +0x70/+0x80 pointers
     are null, per the teardown mapped in the 0x5d509c0
     packet).
4. Old-pointer disposal: given a non-null old pointer, read
   its vtable slot +0x08 (the qword at *(old) + 0x08). If
   that value equals the relocated global at 0x64ed2d8
   (0x5d486c0, an R_X86_64_RELATIVE addend; the routine there
   is endbr64; mov $0x10,%esi; jmp operator delete), delete
   the old pointer with size 0x10 directly. Otherwise call
   the vtable slot value with the old pointer. A null old
   pointer is skipped, and so is the zeroed out slot.
5. Exit: call 0x60d52f0 with source +0x700. That callee
   calls pthread_mutex_unlock on its argument; only the
   argument and the call are pinned here.
6. Virtual finish: call the source object's vtable slot
   +0x300 with (destination, source, 0). If the destination's
   first byte is non-zero, call vtable slot +0x318 with
   (stack temp, source) and, if the qword at temp +0x08 is
   non-null, delete[] it. On +0x318 unwind the landing pad
   instead tests destination +0x08 and releases that array
   before resuming. The third argument of the +0x318
   call is NOT pinned: rdx is set to 0 before the +0x300
   call but may be clobbered by it before the +0x318 call.
7. Return the destination pointer.

The routine has no direct call or tail-jump site anywhere in
the binary: it is reached only through four R_X86_64_RELATIVE
records (0x64c9678, 0x64cb3f0, 0x64cb8d0, 0x64cbed0) whose
addend is the routine address, i.e. vtable slots.

NOT modelled: what the source, the destination, or any field
denotes; what the opaque callees (0x606ca40, 0x5fcbf90,
0x5fcbda0, 0x5fc9520, the vtable slots) compute;
exceptions inside teardown or
behaviour on dangling pointers. The LSDA at 0x408318
selects one or both temporaries on build, refresh and
merge failures. Indirect disposal outside the protected
range has no such handler. A null destination or source raises in the model:
the binary would fault on the same reads.
"""

ENTER_CALLEE = 0x606CA40
EXIT_CALLEE = 0x60D52F0
LOCK_OFFSET = 0x700
BUILD_CALLEE = 0x5FCBF90
MERGE_CALLEE = 0x5FCBDA0
REFRESH_CALLEE = 0x5FC9520
TEARDOWN_CALLEE = 0x5D509C0
VTABLE_SLOT_FINISH = 0x300
VTABLE_SLOT_PRODUCE = 0x318
COUNTER_OFFSET = 0x1938
FLAG_OFFSET = 0x17B0
PTR_OFFSET = 0x1930
FIELD_D40 = 0xD40
FIELD_F50 = 0xF50
FIELD_1100 = 0x1100
GLOBAL_ADDRESS = 0x64ED2D8
GLOBAL_VALUE = 0x5D486C0
DELETE_SIZE = 0x10
TEMP_SIZE = 0x100
TEMP_INIT_08 = 0x400000000
TEMP_INIT_50 = 0x100
TEMP_INIT_60 = 0x00FFFFFFFFFFFFFF
TEMP_UNINITIALIZED = (0x88, 0xEF)
MASK8 = 0xFF
MASK32 = (1 << 32) - 1
MASK64 = (1 << 64) - 1


class Temp:
    """One 0x100-byte record temp exactly as the initializer
    leaves it: only the written slots exist as values; the
    range +0x88..+0xef is explicitly unwritten."""

    def __init__(self):
        self.fields = {0x00: 0, 0x08: TEMP_INIT_08, 0x10: 0,
                       0x18: 0, 0x28: 0, 0x38: 0, 0x48: 0,
                       0x50: TEMP_INIT_50, 0x58: 0,
                       0x60: TEMP_INIT_60, 0x68: 0, 0x70: 0,
                       0x78: 0, 0x80: 0, 0xF0: 0}

    def flag_byte(self):
        return self.fields[0x50] & 0xFF


class Dest:
    """First byte for normal dispatch and pointer at +8 for unwind."""

    def __init__(self, byte0=0, ptr08=None):
        _exact_int(byte0, "byte0", 1 << 512, -(1 << 512))
        if type(ptr08) is bool or type(ptr08) is float or (isinstance(ptr08, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(ptr08) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("ptr08 must be exact")
        self.byte0 = byte0
        self.ptr08 = ptr08


class Source:
    """The source: counter, flag byte, +0x1930 pointer, the
    three opaque field tokens, and the +0x700 lock token."""

    def __init__(self, counter=0, flag=0, ptr_field=None,
                 field_d40="d40", field_f50="f50",
                 field_1100="f1100", lock="lock"):
        _exact_int(counter, "counter", 1 << 512, -(1 << 512))
        _exact_int(flag, "flag", 1 << 512, -(1 << 512))
        if type(ptr_field) is bool or type(ptr_field) is float or (isinstance(ptr_field, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(ptr_field) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("ptr_field must be exact")
        if type(field_d40) is bool or type(field_d40) is float or (isinstance(field_d40, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(field_d40) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("field_d40 must be exact")
        if type(field_f50) is bool or type(field_f50) is float or (isinstance(field_f50, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(field_f50) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("field_f50 must be exact")
        if type(field_1100) is bool or type(field_1100) is float or (isinstance(field_1100, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(field_1100) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("field_1100 must be exact")
        if type(lock) is bool or type(lock) is float or (isinstance(lock, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(lock) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("lock must be exact")
        self.counter = counter
        self.flag = flag
        self.ptr_field = ptr_field
        self.field_d40 = field_d40
        self.field_f50 = field_f50
        self.field_1100 = field_1100
        self.lock = lock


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
    _exact_int(BUILD_CALLEE, "build callee", 1 << 512, -(1 << 512))
    _exact_int(COUNTER_OFFSET, "counter offset", 1 << 512, -(1 << 512))
    _exact_int(DELETE_SIZE, "delete size", 1 << 512, -(1 << 512))
    _exact_int(ENTER_CALLEE, "enter callee", 1 << 512, -(1 << 512))
    _exact_int(EXIT_CALLEE, "exit callee", 1 << 512, -(1 << 512))
    _exact_int(FIELD_1100, "field 1100", 1 << 512, -(1 << 512))
    _exact_int(FIELD_D40, "field d40", 1 << 512, -(1 << 512))
    _exact_int(FIELD_F50, "field f50", 1 << 512, -(1 << 512))
    _exact_int(FLAG_OFFSET, "flag offset", 1 << 512, -(1 << 512))
    _exact_int(GLOBAL_ADDRESS, "global address", 1 << 512, -(1 << 512))
    _exact_int(GLOBAL_VALUE, "global value", 1 << 512, -(1 << 512))
    _exact_int(LOCK_OFFSET, "lock offset", 1 << 512, -(1 << 512))
    _exact_int(MASK32, "mask32", 1 << 512, -(1 << 512))
    _exact_int(MASK64, "mask64", 1 << 512, -(1 << 512))
    _exact_int(MASK8, "mask8", 1 << 512, -(1 << 512))
    _exact_int(MERGE_CALLEE, "merge callee", 1 << 512, -(1 << 512))
    _exact_int(PTR_OFFSET, "ptr offset", 1 << 512, -(1 << 512))
    _exact_int(REFRESH_CALLEE, "refresh callee", 1 << 512, -(1 << 512))
    _exact_int(TEARDOWN_CALLEE, "teardown callee", 1 << 512, -(1 << 512))
    _exact_int(TEMP_INIT_08, "temp init 08", 1 << 512, -(1 << 512))
    _exact_int(TEMP_INIT_50, "temp init 50", 1 << 512, -(1 << 512))
    _exact_int(TEMP_INIT_60, "temp init 60", 1 << 512, -(1 << 512))
    _exact_int(TEMP_SIZE, "temp size", 1 << 512, -(1 << 512))
    _exact_tuple(TEMP_UNINITIALIZED, "temp uninitialized")
    _exact_pinned(TEMP_UNINITIALIZED, "temp uninitialized")
    _exact_int(VTABLE_SLOT_FINISH, "vtable slot finish", 1 << 512, -(1 << 512))
    _exact_int(VTABLE_SLOT_PRODUCE, "vtable slot produce", 1 << 512, -(1 << 512))

def init_temp():
    return Temp()


def dispose_pointer(ptr, hooks):
    """The old-pointer disposal of step 4. A null pointer
    produces no event, matching the binary's null skips."""
    if type(ptr) is bool or type(ptr) is float or (isinstance(ptr, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(ptr) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("ptr must be exact")
    _exact_obj(hooks, "hooks")
    if ptr is None:
        return
    value = hooks.vtable1(ptr) & MASK64
    if value == GLOBAL_VALUE:
        hooks.delete(ptr, DELETE_SIZE)
    else:
        hooks.call_vtable1(ptr, value)


def refresh(dest, source, hooks):
    """Run the whole routine. Hooks is an object with methods
    enter, exit, build, merge, refresh, teardown, virtual300,
    virtual318, vtable1, delete, delete_array, call_vtable1."""
    _exact_obj(dest, "dest")
    _exact_image_data(source, "source")
    _exact_obj(hooks, "hooks")
    if dest is None or source is None:
        raise ValueError("null destination or source")
    lock = source.lock  # R12 holds the address computed at 0x5d50a7c.
    hooks.enter(lock)
    if source.counter & MASK32 != 0:
        source.counter = (source.counter + 1) & MASK32
        hooks.exit(lock)
    else:
        temp1 = init_temp()
        temp2 = None
        old = None
        try:
            # 0x5d50bd8 -> 0x5d50dad. R15 is not a temporary yet.
            hooks.build(source.field_d40, temp1, lock)
            temp2 = init_temp()
            if source.flag & MASK8 != 0:
                hooks.build(source.field_f50, temp2, lock)
            if source.counter & MASK32 == 0:
                new_ptr = hooks.refresh(source.field_1100)
                old = source.ptr_field
                source.ptr_field = new_ptr
        except Exception:
            if temp2 is not None:
                hooks.teardown(temp2)
            hooks.teardown(temp1)
            hooks.exit(lock)
            raise

        # The indirect calls at 0x5d50d90 and 0x5d50d98 lie past
        # the protected interval. The zeroed out slot is a no-op.
        dispose_pointer(old, hooks)
        source.counter = (source.counter + 1) & MASK32
        try:
            if source.flag & MASK8 != 0:
                hooks.merge(source.field_f50, temp2)
            hooks.merge(source.field_d40, temp1)
        finally:
            # Normal return and 0x5d50db9 -> 0x5d50a2f share this order.
            hooks.teardown(temp2)
            hooks.teardown(temp1)
            hooks.exit(lock)
    hooks.virtual300(dest, source, 0)
    if dest.byte0 & MASK8 != 0:
        try:
            ptr08 = hooks.virtual318(source)
        except Exception:
            # The lock is already released. The pad at 0x5d50da1 uses
            # RBP (the destination), while the normal load uses RSP.
            array = dest.ptr08
            if array is not None and array != 0:
                hooks.delete_array(array)
            raise
        if ptr08 is not None and ptr08 != 0:
            hooks.delete_array(ptr08)
    return dest
