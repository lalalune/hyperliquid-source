"""Model of node #115 routine 0x5a52490: the shared release routine
for one embedded cell.

Pinned from the digest-verified node #115 binary
(SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).

The routine takes one argument in rdi: a pointer to a cell with
this layout (offsets from the cell base):

  +0x00  dword state. The value 2 is the released/empty state:
         the routine returns at once and touches nothing else.
         The low byte of the same dword later selects which of
         the two shared destructors runs when the refcount dies.
  +0x08  pointer to a refcount qword (lock-dec target).
  +0x10..+0x2f  not read or written by this routine directly.
  +0x30  callback table pointer, or 0.
  +0x38  callback data value, passed in rdi to the callback.

End to end, in order, for a cell whose state dword is not 2:

1. First callee: an indirect call through slot 0x64dfe40
   (RELATIVE addend 0x5ceafd0) with rdi = the cell itself. Its
   return value is discarded; nothing the routine does next
   depends on it. Its body is not modelled.
2. Pair release on the +0x08 field: rax = [+0x08];
   lock dec qword [rax]. Only when the decrement reaches 0, one
   destructor is called with rdi = cell + 8, chosen by the byte
   at +0x00: nonzero -> slot 0x64dfdc8 (addend 0x5ce8da0);
   zero -> slot 0x64dfdb8 (addend 0x5ce86d0). The destructor
   bodies are not modelled.
3. Callback: rax = [+0x30]. If rax is 0 the routine returns.
   Otherwise it restores its saved registers and tail-jumps to
   [rax + 0x18] with rdi = [+0x38], so the callback returns
   directly to this routine's caller.

Unwind behaviour is pinned by the routine's LSDA call-site
table (decoded in the packet's verify.py):

  - If step 1 raises, the landing pad at 0x5a524ef first runs
    the pair release again through the standalone helper
    0x5a4f0e0 (43 bytes; the same decrement-and-select on the
    +0x08 field, ending in a tail jump to the chosen
    destructor), then performs step 3 as a call, then calls
    _Unwind_Resume (PLT 0x63f0a50).
  - If a step-2 destructor raises, the landing pad at
    0x5a524ea performs only step 3 as a call and then
    _Unwind_Resume; the pair release is not run a second time.
  - If any call inside those cleanup pads raises, the LSDA
    sends control to 0x5a52512 (action 1), which calls through
    slot 0x64df4c0 into the 20-byte shim at 0x1680cab: it loads
    the 36-byte message "panic in a destructor during cleanup"
    (at 0x46e9bd, length 0x24) and calls through slot 0x64e1f28
    (addend 0x1680e40). The final indirect call at 0x5a52512
    is also the byte sequence that follows the _Unwind_Resume
    call in the FDE; _Unwind_Resume does not return.

NOT modelled: what the cell, the refcounted allocation, the two
destructors, the first callee, or the callback denote at a
higher level; who writes the state dword or the +0x30/+0x38
pair; and the bodies of every callee. The [+0x30] / call-through
[table + 0x18] shape matches the drop slot of a raw-waker
vtable, but this packet pins only the offsets, the null test,
and the argument; it does not claim the callback is a waker.
A null +0x08 pointer on a non-released cell raises in the
model: the binary would fault on the lock dec of address 0,
so the model refuses instead of inventing a release.
"""

ROUTINE = 0x5A52490
ROUTINE_FDE = (0x5A52490, 0x5A52518)
ROUTINE_SIZE = 0x88

STATE_OFFSET = 0x00
REFCOUNT_POINTER_OFFSET = 0x08
CALLBACK_TABLE_OFFSET = 0x30
CALLBACK_DATA_OFFSET = 0x38
RELEASED_STATE = 2
MASK32 = (1 << 32) - 1
MASK64 = (1 << 64) - 1

FIRST_CALLEE_SLOT = 0x64DFE40
FIRST_CALLEE = 0x5CEAFD0
FIRST_CALLEE_FDE = (0x5CEAFD0, 0x5CEB1A4)

DESTRUCTOR_NONZERO_SLOT = 0x64DFDC8
DESTRUCTOR_NONZERO = 0x5CE8DA0
DESTRUCTOR_NONZERO_FDE = (0x5CE8DA0, 0x5CE90C1)
DESTRUCTOR_ZERO_SLOT = 0x64DFDB8
DESTRUCTOR_ZERO = 0x5CE86D0
DESTRUCTOR_ZERO_FDE = (0x5CE86D0, 0x5CE8855)

PAIR_HELPER = 0x5A4F0E0
PAIR_HELPER_FDE = (0x5A4F0E0, 0x5A4F10B)

CALLBACK_ENTRY_OFFSET = 0x18

UNWIND_RESUME = 0x63F0A50

PANIC_SHIM_SLOT = 0x64DF4C0
PANIC_SHIM = 0x1680CAB
PANIC_SHIM_FDE = (0x1680CAB, 0x1680CBF)
PANIC_MESSAGE_ADDRESS = 0x46E9BD
PANIC_MESSAGE = "panic in a destructor during cleanup"
PANIC_MESSAGE_LENGTH = 0x24
PANIC_ENTRY_SLOT = 0x64E1F28
PANIC_ENTRY = 0x1680E40

PAD_FOR_FIRST_CALLEE = 0x5A524EF
PAD_FOR_DESTRUCTOR = 0x5A524EA
PAD_FOR_CLEANUP = 0x5A52512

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
    _exact_int(CALLBACK_DATA_OFFSET, "callback data offset", 1 << 512, -(1 << 512))
    _exact_int(CALLBACK_ENTRY_OFFSET, "callback entry offset", 1 << 512, -(1 << 512))
    _exact_int(CALLBACK_TABLE_OFFSET, "callback table offset", 1 << 512, -(1 << 512))
    _exact_int(DESTRUCTOR_NONZERO, "destructor nonzero", 1 << 512, -(1 << 512))
    _exact_tuple(DESTRUCTOR_NONZERO_FDE, "destructor nonzero fde")
    _exact_pinned(DESTRUCTOR_NONZERO_FDE, "destructor nonzero fde")
    _exact_int(DESTRUCTOR_NONZERO_SLOT, "destructor nonzero slot", 1 << 512, -(1 << 512))
    _exact_int(DESTRUCTOR_ZERO, "destructor zero", 1 << 512, -(1 << 512))
    _exact_tuple(DESTRUCTOR_ZERO_FDE, "destructor zero fde")
    _exact_pinned(DESTRUCTOR_ZERO_FDE, "destructor zero fde")
    _exact_int(DESTRUCTOR_ZERO_SLOT, "destructor zero slot", 1 << 512, -(1 << 512))
    _exact_int(FIRST_CALLEE, "first callee", 1 << 512, -(1 << 512))
    _exact_tuple(FIRST_CALLEE_FDE, "first callee fde")
    _exact_pinned(FIRST_CALLEE_FDE, "first callee fde")
    _exact_int(FIRST_CALLEE_SLOT, "first callee slot", 1 << 512, -(1 << 512))
    _exact_int(MASK32, "mask32", 1 << 512, -(1 << 512))
    _exact_int(MASK64, "mask64", 1 << 512, -(1 << 512))
    _exact_int(PAD_FOR_CLEANUP, "pad for cleanup", 1 << 512, -(1 << 512))
    _exact_int(PAD_FOR_DESTRUCTOR, "pad for destructor", 1 << 512, -(1 << 512))
    _exact_int(PAD_FOR_FIRST_CALLEE, "pad for first callee", 1 << 512, -(1 << 512))
    _exact_int(PAIR_HELPER, "pair helper", 1 << 512, -(1 << 512))
    _exact_tuple(PAIR_HELPER_FDE, "pair helper fde")
    _exact_pinned(PAIR_HELPER_FDE, "pair helper fde")
    _exact_int(PANIC_ENTRY, "panic entry", 1 << 512, -(1 << 512))
    _exact_int(PANIC_ENTRY_SLOT, "panic entry slot", 1 << 512, -(1 << 512))
    _exact_str(PANIC_MESSAGE, "panic message")
    _exact_int(PANIC_MESSAGE_ADDRESS, "panic message address", 1 << 512, -(1 << 512))
    _exact_int(PANIC_MESSAGE_LENGTH, "panic message length", 1 << 512, -(1 << 512))
    _exact_int(PANIC_SHIM, "panic shim", 1 << 512, -(1 << 512))
    _exact_tuple(PANIC_SHIM_FDE, "panic shim fde")
    _exact_pinned(PANIC_SHIM_FDE, "panic shim fde")
    _exact_int(PANIC_SHIM_SLOT, "panic shim slot", 1 << 512, -(1 << 512))
    _exact_int(REFCOUNT_POINTER_OFFSET, "refcount pointer offset", 1 << 512, -(1 << 512))
    _exact_int(RELEASED_STATE, "released state", 1 << 512, -(1 << 512))
    _exact_int(ROUTINE, "routine", 1 << 512, -(1 << 512))
    _exact_tuple(ROUTINE_FDE, "routine fde")
    _exact_pinned(ROUTINE_FDE, "routine fde")
    _exact_int(ROUTINE_SIZE, "routine size", 1 << 512, -(1 << 512))
    _exact_int(STATE_OFFSET, "state offset", 1 << 512, -(1 << 512))
    _exact_int(UNWIND_RESUME, "unwind resume", 1 << 512, -(1 << 512))

def _exact(value, bits, name):
    """Read a native field at exact width: bool/float spellings refuse,
    wide values wrap to the field width."""
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    _exact_int(bits, "bits", 1 << 512, -(1 << 512))
    _exact_str(name, "name")
    if type(value) is not int:
        raise ValueError(f"{name} must be an exact {bits}-bit integer")
    return value & ((1 << bits) - 1)


class CleanupPanic(Exception):
    """A second exception escaped a cleanup pad: the binary calls
    the 0x1680cab shim ('panic in a destructor during cleanup')
    instead of resuming the unwind."""


class Cell:
    """The released cell, reduced to the fields the routine reads.

    state: the dword at +0x00 (its low byte is the destructor
    selector). refcount: the integer behind the +0x08 pointer, or
    None to model a null +0x08 pointer. callback_table: the
    +0x30 value (0 = absent). callback_data: the +0x38 value.
    """

    def __init__(self, state, refcount, callback_table=0,
                 callback_data=0):
        self.state = state
        self.refcount = refcount
        self.callback_table = callback_table
        self.callback_data = callback_data

    @property
    def selector_byte(self):
        return _exact(self.state, 32, "state") & 0xFF


def _pair_release(cell, events, fails):
    """Decrement the +0x08 refcount; on reaching 0 call the
    selector-chosen destructor with the +0x08 field address.
    Shared verbatim by the main path, the standalone helper
    0x5a4f0e0, and both cleanup pads."""
    _exact_obj(cell, "cell")
    _exact_list(events, "events")
    if type(fails) not in (set, frozenset):
        raise ValueError("fails must be an exact set")
    if cell.refcount is None:
        raise ValueError("null +0x08 refcount pointer")
    cell.refcount = (_exact(cell.refcount, 64, "refcount") - 1) & MASK64
    events.append(("dec", cell.refcount))
    if cell.refcount == 0:
        if cell.selector_byte != 0:
            destructor = DESTRUCTOR_NONZERO
        else:
            destructor = DESTRUCTOR_ZERO
        events.append(("destructor", destructor, "cell+0x8"))
        if "destructor" in fails:
            raise RuntimeError("destructor raised")


def _callback(cell, events, fails, tail):
    """The +0x30/+0x38 step: absent table means no call at all.
    On the main path it is a tail jump; in cleanup pads a call."""
    _exact_obj(cell, "cell")
    _exact_list(events, "events")
    if type(fails) not in (set, frozenset):
        raise ValueError("fails must be an exact set")
    _exact_bool(tail, "tail")
    table = _exact(cell.callback_table, 64, "callback_table")
    if table == 0:
        return False
    events.append(("callback-tail" if tail else "callback-call",
                   (table + CALLBACK_ENTRY_OFFSET) & MASK64,
                   _exact(cell.callback_data, 64, "callback_data")))
    if "callback" in fails:
        raise RuntimeError("callback raised")
    return True


def release(cell, events, fail=None):
    """Run the routine on `cell`, appending observable events.

    `fail` injects raises at named steps: "first" (the
    0x5ceafd0 call), "destructor", "callback" -- one name or a
    set of names. Returns "noop" (state
    was already 2), "returned" (no callback table), or
    "tail-called" (the callback was tail-jumped to). A raise
    from a main-path step propagates after its cleanup pad has
    run; a raise inside a cleanup pad raises CleanupPanic.
    """
    _exact_obj(cell, "cell")
    _exact_list(events, "events")
    if fail is not None and type(fail) is not str and type(fail) not in (set, frozenset):
        raise ValueError("fail must be exact text or an exact set")
    if isinstance(fail, str):
        fails = {fail}
    else:
        fails = set(fail or [])
    # State is the +0x00 dword. The released arm touches nothing
    # else; on the live arm validate refcount/callback fields
    # before the first callee event or any decrement.
    if _exact(cell.state, 32, "state") == RELEASED_STATE:
        events.append(("noop",))
        return "noop"
    if cell.refcount is not None:
        _exact(cell.refcount, 64, "refcount")
    if _exact(cell.callback_table, 64, "callback_table") != 0:
        _exact(cell.callback_data, 64, "callback_data")
    try:
        events.append(("first-callee", FIRST_CALLEE, "cell"))
        if "first" in fails:
            raise RuntimeError("first callee raised")
    except RuntimeError:
        # Landing pad 0x5a524ef: pair release via the standalone
        # helper, the callback step as a call, then resume.
        try:
            events.append(("pair-helper", PAIR_HELPER))
            _pair_release(cell, events, fails)
            _callback(cell, events, fails, tail=False)
        except RuntimeError:
            events.append(("cleanup-panic", PANIC_SHIM,
                           PANIC_MESSAGE))
            raise CleanupPanic(PANIC_MESSAGE)
        events.append(("resume", UNWIND_RESUME))
        raise
    try:
        _pair_release(cell, events, fails)
    except RuntimeError:
        # Landing pad 0x5a524ea: callback step as a call, then
        # resume. The pair release is NOT run a second time.
        try:
            _callback(cell, events, fails, tail=False)
        except RuntimeError:
            events.append(("cleanup-panic", PANIC_SHIM,
                           PANIC_MESSAGE))
            raise CleanupPanic(PANIC_MESSAGE)
        events.append(("resume", UNWIND_RESUME))
        raise
    if _callback(cell, events, fails, tail=True):
        return "tail-called"
    return "returned"

