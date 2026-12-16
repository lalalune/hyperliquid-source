"""Model of the node #115 value transition routine at 0x5a2f550.

Transcribed from the digest-verified work binary (SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).
The routine is a four-state transition over one environment
object. The state byte at env +0x90 selects the arm through a
four-entry relative jump table at 0x938f54:

  state 0: copy the binary64 at env +0x0 to env +0x8; if it
    compares equal to 0.0 (ordered), store state 1 and return 0.
    Otherwise store it at env +0x10, clear the tag byte at
    env +0x88, and run the helper arm below.
  state 3: run the helper arm directly (no copy, no tag clear).
  helper arm: call the helper (0x5a2f760) with env +0x10 and the
    routine's own second argument forwarded unmodified. If the
    helper returns true, store state 3 and return 1. If it
    returns false and the tag byte is 3 by then, release the
    counted field at env +0x20 (decrement its counter; on zero
    call the destructor selected by the flag byte at env +0x18)
    and release the field at env +0x28 via 0x5a52490; store
    state 1 and return 0 either way.
  states 1 and 2: the completion and panicking resume guards
    unwind without local cleanup or a state write.
  helper unwind: drop the slot at +0x10 via 0x5a55e70, using
    the same tag-3 test and releases as the false path.
  destructor unwind: release +0x28 once. A first exception
    escaping the helper or a release stores state 2 before
    resuming. A second exception during cleanup is terminal.

States above 3 are not modelled: the binary would dispatch
through table slots past the four in-window entries, and no
caller-visible write of such a state is pinned. The state, tag
and flag fields are single bytes, so each is read at byte width:
only its low 8 bits select the arm (a stored 0x100 reads as
state 0, a tag of 0x103 reads as tag 3, a flag of 0x100 reads
as flag clear). Each such field, the qword arc counter and the
helper's AL verdict must be an exact integer when read: a bool
does not alias a native operand and a float/string/None is
refused with ValueError instead of crashing on the mask. Fields
on an arm that never reads them stay unread.
"""

if __package__:
    from .async_duration_step_2f760_115 import CleanupPanic as HelperCleanupPanic
    from .shared_release_52490_115 import CleanupPanic, PANIC_MESSAGE, PANIC_SHIM
else:
    from async_duration_step_2f760_115 import CleanupPanic as HelperCleanupPanic
    from shared_release_52490_115 import CleanupPanic, PANIC_MESSAGE, PANIC_SHIM


ROUTINE = 0x5A2F550
ROUTINE_FDE = (0x5A2F550, 0x5A2F661)
JUMP_TABLE = 0x938F54
TABLE_TARGETS = (0x5A2F571, 0x5A2F60E, 0x5A2F601, 0x5A2F597)

VALUE_OFFSET = 0x0
COPY_OFFSET = 0x8
SLOT_OFFSET = 0x10
FLAG_OFFSET = 0x18
ARC_OFFSET = 0x20
FIELD28_OFFSET = 0x28
TAG_OFFSET = 0x88
STATE_OFFSET = 0x90

HELPER = 0x5A2F760
HELPER_FDE = (0x5A2F760, 0x5A2FA70)
RELEASE = 0x5A52490
RELEASE_FDE = (0x5A52490, 0x5A52518)
CLEANUP_SLOT = 0x5A55E70

ARC_DTOR_FLAG_SET = 0x5CE8DA0    # via GOT slot 0x64dfdc8
ARC_DTOR_FLAG_CLEAR = 0x5CE86D0  # via GOT slot 0x64dfdb8

GLOBAL_CELL = 0x64B8130
GLOBAL_CELL_VALUE = 0x4326C1
GUARD_COMPLETION = 0x1681E60     # via GOT slot 0x64e1368
GUARD_PANICKING = 0x1681E80      # via GOT slot 0x64e1360
GUARD_MESSAGE_COMPLETION = "`async fn` resumed after completion"
GUARD_MESSAGE_PANICKING = "`async fn` resumed after panicking"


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
    _exact_int(ARC_DTOR_FLAG_CLEAR, "arc dtor flag clear", 1 << 512, -(1 << 512))
    _exact_int(ARC_DTOR_FLAG_SET, "arc dtor flag set", 1 << 512, -(1 << 512))
    _exact_int(ARC_OFFSET, "arc offset", 1 << 512, -(1 << 512))
    _exact_int(CLEANUP_SLOT, "cleanup slot", 1 << 512, -(1 << 512))
    _exact_int(COPY_OFFSET, "copy offset", 1 << 512, -(1 << 512))
    _exact_int(FIELD28_OFFSET, "field28 offset", 1 << 512, -(1 << 512))
    _exact_int(FLAG_OFFSET, "flag offset", 1 << 512, -(1 << 512))
    _exact_int(GLOBAL_CELL, "global cell", 1 << 512, -(1 << 512))
    _exact_int(GLOBAL_CELL_VALUE, "global cell value", 1 << 512, -(1 << 512))
    _exact_int(GUARD_COMPLETION, "guard completion", 1 << 512, -(1 << 512))
    _exact_str(GUARD_MESSAGE_COMPLETION, "guard message completion")
    _exact_str(GUARD_MESSAGE_PANICKING, "guard message panicking")
    _exact_int(GUARD_PANICKING, "guard panicking", 1 << 512, -(1 << 512))
    _exact_int(HELPER, "helper", 1 << 512, -(1 << 512))
    _exact_tuple(HELPER_FDE, "helper fde")
    _exact_pinned(HELPER_FDE, "helper fde")
    _exact_int(JUMP_TABLE, "jump table", 1 << 512, -(1 << 512))
    _exact_str(PANIC_MESSAGE, "panic message")
    _exact_int(PANIC_SHIM, "panic shim", 1 << 512, -(1 << 512))
    _exact_int(RELEASE, "release", 1 << 512, -(1 << 512))
    _exact_tuple(RELEASE_FDE, "release fde")
    _exact_pinned(RELEASE_FDE, "release fde")
    _exact_int(ROUTINE, "routine", 1 << 512, -(1 << 512))
    _exact_tuple(ROUTINE_FDE, "routine fde")
    _exact_pinned(ROUTINE_FDE, "routine fde")
    _exact_int(SLOT_OFFSET, "slot offset", 1 << 512, -(1 << 512))
    _exact_int(STATE_OFFSET, "state offset", 1 << 512, -(1 << 512))
    _exact_tuple(TABLE_TARGETS, "table targets")
    _exact_pinned(TABLE_TARGETS, "table targets")
    _exact_int(TAG_OFFSET, "tag offset", 1 << 512, -(1 << 512))
    _exact_int(VALUE_OFFSET, "value offset", 1 << 512, -(1 << 512))

def _read(value, name, mask):
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    _exact_str(name, "name")
    _exact_int(mask, "mask", 1 << 512, -(1 << 512))
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value & mask


class Env:
    """The environment object the routine transitions."""

    def __init__(self, value=0.0, flag=0, arc_count=1, tag=0,
                 state=0):
        if isinstance(value, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int, float)) and type(value) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int, float, bool):
            raise ValueError("value must be exact")
        if isinstance(flag, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int, float)) and type(flag) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int, float, bool):
            raise ValueError("flag must be exact")
        if isinstance(arc_count, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int, float)) and type(arc_count) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int, float, bool):
            raise ValueError("arc_count must be exact")
        if isinstance(tag, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int, float)) and type(tag) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int, float, bool):
            raise ValueError("tag must be exact")
        if isinstance(state, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int, float)) and type(state) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int, float, bool):
            raise ValueError("state must be exact")
        self.value = value        # binary64 at +0x0
        self.copy = None          # binary64 at +0x8 (None = unwritten)
        self.slot = None          # binary64 at +0x10 (None = unwritten)
        self.flag = flag          # byte at +0x18
        self.arc_count = arc_count  # counter cell behind +0x20
        self.tag = tag            # byte at +0x88
        self.state = state        # byte at +0x90


def _guard_unwind(events, guard, message):
    _exact_list(events, "events")
    _exact_int(guard, "guard", 1 << 512, -(1 << 512))
    _exact_str(message, "message")
    events.append("guard %#x called with global cell %#x"
                  % (guard, GLOBAL_CELL))
    return ("unwind", message)


def _cleanup(events, site, operation):
    _exact_list(events, "events")
    _exact_int(site, "site", 1 << 512, -(1 << 512))
    _exact_callable(operation, "operation")
    try:
        operation()
    except CleanupPanic:
        raise
    except Exception as second:
        events.append("cleanup panic %#x at %#x" % (PANIC_SHIM, site))
        raise CleanupPanic(PANIC_MESSAGE) from second


def _drop_slot(env, events, on_drop, *, unwinding):
    _exact_obj(env, "env")
    _exact_list(events, "events")
    if on_drop is not None:
        if not callable(on_drop):
            raise ValueError("on_drop must be callable")
    _exact_bool(unwinding, "unwinding")
    # 0x5a2f5b1 inline, or 0x5a55e74 with slot = env + 0x10.
    if _read(env.tag, "tag", 0xFF) != 3:
        return
    dtor = (ARC_DTOR_FLAG_SET if _read(env.flag, "flag", 0xFF)
            else ARC_DTOR_FLAG_CLEAR)
    env.arc_count = (_read(env.arc_count, "arc_count",
                           (1 << 64) - 1) - 1) & ((1 << 64) - 1)
    events.append("arc counter at +0x20 decremented to %d" % env.arc_count)

    def release():
        events.append("release field +0x28 via %#x" % RELEASE)
        if on_drop is not None:
            on_drop(RELEASE)

    if env.arc_count == 0:
        events.append("arc destructor %#x called" % dtor)
        if on_drop is not None:
            try:
                on_drop(dtor)
            except CleanupPanic:
                raise
            except Exception:
                # 0x5a2f61b inline or 0x5a55ec5 in the slot drop.
                _cleanup(events, 0x5A55EDC if unwinding else 0x5A2F629, release)
                raise
    release()


def _poison(env, events):
    _exact_obj(env, "env")
    _exact_list(events, "events")
    env.state = 2
    events.append("state := 2; resume unwind")


def _helper_arm(env, helper, arg, events, on_drop):
    _exact_obj(env, "env")
    _exact_callable(helper, "helper")
    _exact_list(events, "events")
    if on_drop is not None:
        if not callable(on_drop):
            raise ValueError("on_drop must be callable")
    events.append("helper %#x called with env +0x10 and the "
                  "forwarded second argument" % HELPER)
    try:
        verdict = helper(env, arg, events)
    except (CleanupPanic, HelperCleanupPanic):
        raise
    except Exception:
        events.append("drop slot +0x10 via %#x" % CLEANUP_SLOT)
        _cleanup(events, 0x5A2F65B,
                 lambda: _drop_slot(env, events, on_drop, unwinding=True))
        _poison(env, events)
        raise
    if _read(verdict, "helper verdict", 0xFF):
        env.state = 3
        events.append("state := 3")
        return ("returned", 1)
    try:
        _drop_slot(env, events, on_drop, unwinding=False)
    except CleanupPanic:
        raise
    except Exception:
        _poison(env, events)
        raise
    env.state = 1
    events.append("state := 1")
    return ("returned", 0)


def transition(env, helper, arg, events, *, on_drop=None):
    """Run one transition of the routine at 0x5a2f550.

    helper is the verdict callable for 0x5a2f760: it receives
    (env, arg, events), may rewrite env.tag, and returns AL.
    Optional on_drop(target) models the selected destructor or
    shared release. Exceptions from either callable unwind.
    CleanupPanic represents a terminal call to 0x1680cab.
    arg is the routine's second argument, forwarded to the
    helper unmodified and otherwise unread. Returns
    ("returned", 0|1) or ("unwind", guard message).
    """
    _exact_obj(env, "env")
    _exact_callable(helper, "helper")
    _exact_list(events, "events")
    if on_drop is not None:
        if not callable(on_drop):
            raise ValueError("on_drop must be callable")
    _exact_tables()
    state = _read(env.state, "state", 0xFF)
    if state == 0:
        env.copy = env.value
        events.append("copy +0x0 -> +0x8")
        if env.value == 0.0:
            env.state = 1
            events.append("state := 1")
            return ("returned", 0)
        env.slot = env.value
        env.tag = 0
        events.append("store +0x0 -> +0x10; tag := 0")
        return _helper_arm(env, helper, arg, events, on_drop)
    if state == 3:
        return _helper_arm(env, helper, arg, events, on_drop)
    if state == 1:
        return _guard_unwind(events, GUARD_COMPLETION,
                             GUARD_MESSAGE_COMPLETION)
    if state == 2:
        return _guard_unwind(events, GUARD_PANICKING,
                             GUARD_MESSAGE_PANICKING)
    raise ValueError("state byte %#x not modelled" % state)
