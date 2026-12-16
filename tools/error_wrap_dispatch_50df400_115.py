"""Model of node #115 routine 0x50df400: the error-wrap
dispatch.

The routine (FDE 0x50df400..0x50df4b6, 182 bytes) is the
callee the merged loader-checkpoint packet
(RE-017-loader-checkpoint-result-115) named twice from the
caller side -- compact_binary_error_wrap at 0x50ddc6a and
expanded_binary_error_wrap at 0x50dedca both call it -- but
left as a boundary ("the callee body is not pinned"), and
the merged curl-body-helper packet (RE-012) passed a
three-word descriptor to it while recording "Error/result
enum names are unknown". This model pins the routine's own
instructions end to end.

Signature: the routine takes rdi = an opaque pointer (never
dereferenced, only stored into the descriptor below) and
rsi = a pointer to a 24-byte value V:

    V +0x00  tag word (the discriminant carrier)
    V +0x08  payload word A
    V +0x10  payload word B

What the routine does, in its own instruction order:

  1. It builds a 32-byte descriptor on its stack:
       D +0x00 = the rdi argument, verbatim
       D +0x08 = 0x5616320 (a 19-byte thunk, FDE
                 0x5616320..0x5616333, that re-packs a
                 two-word environment and tail-jumps through
                 the GOT slot 0x64df520, resolved by an
                 R_X86_64_RELATIVE record to 0x1681da0)
       D +0x10 = the rsi argument (the value pointer)
       D +0x18 = the qword loaded from the GOT slot
                 0x64e0a48, resolved by an R_X86_64_RELATIVE
                 record to 0x5c3f000 (an FDE start,
                 0x5c3f000..0x5c3f100)
     and calls the wrap callee 0x5101070 (FDE
     0x5101070..0x51010aa, 58 bytes) once, with
     rdi = 0x44e417 (a .rodata address inside the binary's
     string-fragment table) and rsi = the descriptor
     address. The callee's body is by contract only here
     (below); the routine returns the callee's rax on every
     non-exception path.
  2. It loads the tag word T = [V +0x00] (after the call)
     and computes an effective discriminant:
       disc = T XOR 0x8000000000000000   if T, read as a
                                          signed qword, is
                                          negative (top bit
                                          set)
       disc = 4                          otherwise
  3. If 1 <= disc <= 3 (tested as (disc - 1) < 3,
     unsigned), it returns the wrap result at once: the
     value's payload words are not read and nothing is
     dropped.
  4. If disc == 0 (which forces T == 0x8000000000000000),
     it calls the drop callee 0x50f0580 (FDE
     0x50f0580..0x50f064e, 206 bytes) with rdi = the
     payload word B ([V +0x10], passed by value), then
     returns the wrap result.
  5. On the remaining slow path (disc == 4 or disc >= 5):
     if T == 0 it returns the wrap result with no drop.
     Otherwise it calls the function pointer stored in
     the GOT slot 0x64df4a0 -- resolved by an
     R_X86_64_RELATIVE record to 0x635de30 (FDE
     0x635de30..0x635ded5, 165 bytes) -- with
     rdi = payload word A ([V +0x08], by value),
     rsi = T (the tag word, still in rsi from step 2) and
     rdx = 0, then returns the wrap result.

The routine writes nothing outside its own stack frame: the
value V, the rdi pointee and the descriptor's two function
words are read (or stored into the frame) but never written
through. It has no loop; every path makes the wrap call,
then at most one drop call.

Exception exit: the block at 0x50df49d..0x50df4b6 is the
FDE's landing pad (no direct branch in the body targets
it). It saves the exception pointer in r14, calls the
cleanup callee 0x50f0690 (FDE 0x50f0690..0x50f06d6, 70
bytes) on the value pointer -- that callee opens with the
same tag/discriminant computation as step 2 and is the
value's full destructor -- then calls _Unwind_Resume
through the PLT at 0x63f0a50, and ends with a call through
the GOT slot 0x64df4c0, resolved by an R_X86_64_RELATIVE
record to the 20-byte message stub at 0x1680cab (FDE
0x1680cab..0x1680cbf), reachable only if _Unwind_Resume
returns. The only call in the body that can throw is the
wrap call (the two drop calls run after it, on the return
path the pad does not cover). The model runs
cleanup(value) when the wrap call throws, then
propagates; the drop calls are outside the pad.

Callee contracts (bodies not claimed by this packet):
  * wrap(desc_id, descriptor) -> result: called exactly
    once, with desc_id = 0x44e417 and the descriptor built
    in step 1; its return value is the routine's return
    value on every non-exception path.
  * drop_b(word_b): called only on the disc == 0 path,
    with the payload word B as its sole argument.
  * drop_tagged(word_a, tag, 0): called only on the slow
    path with T != 0, with the payload word A, the tag
    word and a zero third argument, through the GOT
    function pointer above.
  * cleanup(value): called with the value pointer only when wrap throws.

Memory interface: `mem` is a bytearray addressed by
absolute address minus MEM_BASE (MEM_BASE = 0 in the
model's own coordinate system; callers translate). The
four callees are supplied as one `env` object with
wrap/cleanup/drop_b/drop_tagged callables, so the tests and the
differential answer them with recording stubs.
"""

DESCRIPTOR_ID = 0x44E417
DESCRIPTOR_THUNK = 0x5616320
DESCRIPTOR_FN = 0x5C3F000

SIGN_BIT = 0x8000000000000000
MASK64 = 0xFFFFFFFFFFFFFFFF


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
    _exact_int(DESCRIPTOR_FN, "descriptor fn", 1 << 512, -(1 << 512))
    _exact_int(DESCRIPTOR_ID, "descriptor id", 1 << 512, -(1 << 512))
    _exact_int(DESCRIPTOR_THUNK, "descriptor thunk", 1 << 512, -(1 << 512))
    _exact_int(MASK64, "mask64", 1 << 512, -(1 << 512))
    _exact_int(SIGN_BIT, "sign bit", 1 << 512, -(1 << 512))

def _rd64(mem, addr):
    _exact_image_data(mem, "mem")
    _exact_int(addr, "addr", 1 << 512, -(1 << 512))
    return int.from_bytes(mem[addr:addr + 8], "little")


def discriminant(tag):
    """The routine's effective discriminant for a tag word:
    the tag with its sign bit flipped when the tag is
    negative as a signed qword, else the constant 4."""
    _exact_int(tag, "tag", 1 << 512, -(1 << 512))
    if tag & SIGN_BIT:
        return tag ^ SIGN_BIT
    return 4


def build_descriptor(out, value):
    """The 32-byte stack descriptor the routine passes to
    the wrap callee, as a tuple of four qwords."""
    _exact_int(out, "out", 1 << 512, -(1 << 512))
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    return (out & MASK64, DESCRIPTOR_THUNK, value & MASK64,
            DESCRIPTOR_FN)


def error_wrap(mem, out, value, env):
    """Run the error-wrap dispatch 0x50df400 against the
    model memory.

    `out` is the rdi argument (stored into the descriptor,
    never dereferenced), `value` is the address of the
    24-byte value. `env.wrap(desc_id, descriptor)` is
    called once and its return value is returned on every
    path; `env.drop_b(word_b)` and
    `env.drop_tagged(word_a, tag, 0)` are the conditional
    drop calls. If `env.wrap` throws, `env.cleanup(value)`
    runs and the exception propagates.
    """
    _exact_image_data(mem, "mem")
    _exact_int(out, "out", 1 << 512, -(1 << 512))
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    _exact_obj(env, "env")
    _exact_tables()
    try:
        result = env.wrap(DESCRIPTOR_ID, build_descriptor(out, value))
    except Exception:
        env.cleanup(value)
        raise
    tag = _rd64(mem, value)
    disc = discriminant(tag)
    if (disc - 1) & MASK64 < 3:
        return result
    if disc == 0:
        env.drop_b(_rd64(mem, value + 0x10))
        return result
    if tag == 0:
        return result
    env.drop_tagged(_rd64(mem, value + 0x08), tag, 0)
    return result
