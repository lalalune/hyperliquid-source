"""Python model of node #115's SystemClockWrapper vtable (RE-001).

Faithful model of the 33 windows in
research/work-items/RE-001-systemclock-wrapper-vtable-115/:
the SystemClockWrapper vtable (stored pointer 0x64cdd88, 26 slots),
the EmulatedSystemClock overrides (vtable 0x64d1650) and the
PosixClock slots that identify the shared slots (vtable 0x64ce930),
with the wrapper constructor C1 0x5fd0090 and the destructor D0
0x6029500 by contract.

The wrapper is 0x30 bytes: +0x00 vtable, +0x08..+0x18 zeroed by the
ctor (a 3-pointer range whose exact container identity is open),
+0x20 shared_ptr<SystemClock> target, +0x28 its control block.

Three dispatch rules cover the time methods:
- chain-walk (slots 19 NowMicros, 23 SleepForMicroseconds, 24
  GetCurrentTime): an 8-level unrolled walk; each level compares
  its slot pointer against the GOT canonical for that slot
  (slot 19: GOT 0x64ecf80 -> 0x5d4d490; slot 23: GOT 0x64ed5f8 ->
  0x5dd41a0; slot 24: GOT 0x64ed3e8 -> 0x5d4b100); the first level
  whose slot differs from the canonical is called; when all 8
  levels match, the 9th level's slot is called unconditionally.
- single-level forwarding (slots 20 NowNanos, 21 CPUMicros, 22
  CPUNanos): a plain tail-jump to the wrapped clock's same slot.
- slot 25 TimeToString calls the wrapped clock's slot 25 with
  (Status-out, this).

The Configurable/Customizable base methods (slots 2, 3, 6, 7, 9,
10, 11, 13) are pinned by identity, entry contract and callees;
their full internals are the Configurable component's own work and
are modelled here as named hooks, exactly as the binary calls them.

Bound to node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
"""

# --- vtable geometry ---------------------------------------------------

WRAPPER_VTABLE = 0x64CDD88
EMULATED_VTABLE = 0x64D1650
POSIX_VTABLE = 0x64CE930

# GOT canonicals the chain-walk compares each level's slot against.
CHAIN_CANONICAL = {
    19: (0x64ECF80, 0x5D4D490),  # NowMicros
    23: (0x64ED5F8, 0x5DD41A0),  # SleepForMicroseconds
    24: (0x64ED3E8, 0x5D4B100),  # GetCurrentTime
}

# Slot -> (function address, identity). None means the slot is null
# (no R_X86_64_RELATIVE record): the wrapper leaves slots 0, 1 and
# 14 null.
WRAPPER_SLOTS = {
    0: None,  # D1 (null in the wrapper vtable)
    1: None,  # D0 (null in the wrapper vtable)
    2: (0x609D760, "rocksdb::Customizable::GetOption"),
    3: (0x609DC40, "rocksdb::Customizable::AreEquivalent"),
    4: (0x5D32560, "returns empty std::string (C++ name open)"),
    5: (0x5FCF590, "rocksdb::SystemClockWrapper::PrepareOptions"),
    6: (0x6096790, "rocksdb::Configurable::ValidateOptions"),
    7: (0x5D2E090, "rocksdb::Customizable::GetOptionsPtr"),
    8: (0x60956F0, "returns empty Status (C++ name open)"),
    9: (0x609D0E0, "rocksdb::Configurable::ConfigureOptions"),
    10: (0x60986B0, "rocksdb::Configurable::ParseOption"),
    11: (0x6095710, "rocksdb::Configurable::OptionsAreEqual"),
    12: (0x5FCDAE0, "rocksdb::SystemClockWrapper::SerializeOptions"),
    13: (0x609D980, "rocksdb::Customizable::GetOptionName"),
    14: None,  # Name() (null in the wrapper vtable)
    15: (0x5D32A30, "rocksdb::Customizable::GetId"),
    16: (0x5D2E770, "rocksdb::Customizable::IsInstanceOf"),
    17: (0x5FCC3F0, "returns *(this+0x20), the wrapped clock"),
    18: (0x5D2CA10, 'returns "" (C++ name open)'),
    19: (0x5D4D490, "rocksdb::SystemClockWrapper::NowMicros"),
    20: (0x5FCC340, "forwards to wrapped slot 20 (NowNanos)"),
    21: (0x5FCC360, "forwards to wrapped slot 21 (CPUMicros)"),
    22: (0x5FCC380, "forwards to wrapped slot 22 (CPUNanos)"),
    23: (0x5DD41A0, "rocksdb::SystemClockWrapper::SleepForMicroseconds"),
    24: (0x5D4B100, "GetCurrentTime (canonical chain-walk)"),
    25: (0x5FCC3A0, "rocksdb::SystemClockWrapper::TimeToString"),
}

EMULATED_OVERRIDES = {
    0: (0x6029110, "EmulatedSystemClock D1 (installs the wrapper vtable)"),
    1: (0x6029620, "EmulatedSystemClock D0 (installs the wrapper vtable)"),
    14: (0x60257A0, 'Name() -> "TimeEmulatedSystemClock"'),
    19: (0x60259E0, "EmulatedSystemClock::NowMicros"),
    20: (0x60259A0, "EmulatedSystemClock::NowNanos"),
    21: (0x6025A30, "EmulatedSystemClock::CPUMicros"),
    22: (0x6025A10, "EmulatedSystemClock::CPUNanos"),
    23: (0x6025B40, "EmulatedSystemClock::SleepForMicroseconds"),
    24: (0x6025EB0, "EmulatedSystemClock::GetCurrentTime"),
}

POSIX_SLOTS = {
    5: (0x6095E70, "rocksdb::Configurable::PrepareOptions (base)"),
    12: (0x609DE80, "rocksdb::Customizable::SerializeOptions (base)"),
    14: (0x5FE0FE0, 'Name() -> "DefaultClock"'),
    17: (0x5D2CA00, "returns null"),
    18: (0x5FE0FF0, 'returns "PosixClock"'),
    19: (0x5FE1540, "PosixClock::NowMicros"),
    20: (0x5FE14F0, "PosixClock::NowNanos"),
    21: (0x5FE1480, "PosixClock::CPUMicros"),
    22: (0x5FE1430, "PosixClock::CPUNanos"),
    23: (0x5FE1420, "PosixClock::SleepForMicroseconds"),
    24: (0x5FE2230, "PosixClock::GetCurrentTime"),
    25: (0x5FE1340, "PosixClock::TimeToString"),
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
    _exact_dict(CHAIN_CANONICAL, "chain canonical")
    _exact_pinned(CHAIN_CANONICAL, "chain canonical")
    _exact_dict(EMULATED_OVERRIDES, "emulated overrides")
    _exact_pinned(EMULATED_OVERRIDES, "emulated overrides")
    _exact_int(EMULATED_VTABLE, "emulated vtable", 1 << 512, -(1 << 512))
    _exact_dict(POSIX_SLOTS, "posix slots")
    _exact_pinned(POSIX_SLOTS, "posix slots")
    _exact_int(POSIX_VTABLE, "posix vtable", 1 << 512, -(1 << 512))
    _exact_dict(WRAPPER_SLOTS, "wrapper slots")
    _exact_pinned(WRAPPER_SLOTS, "wrapper slots")
    _exact_int(WRAPPER_VTABLE, "wrapper vtable", 1 << 512, -(1 << 512))

def slot_address(vtable_slots, slot):
    """The function address a vtable holds at `slot`, or None when
    the slot is null."""
    _exact_dict(vtable_slots, "vtable_slots")
    _exact_int(slot, "slot", 1 << 512, -(1 << 512))
    _exact_tables()
    entry = vtable_slots.get(slot)
    return entry[0] if entry else None


# --- clocks ------------------------------------------------------------

class Status:
    """An OK Status is a 16-byte zero; the model keeps only the ok flag."""

    def __init__(self, ok=True, message=""):
        _exact_bool(ok, "ok")
        _exact_str(message, "message")
        self.ok = ok
        self.message = message

    def __repr__(self):
        return "Status(ok=%r)" % self.ok


class Clock:
    """A clock object: a vtable (slot -> callable) plus the fields
    the wrapper family reads. `slot_fn` holds the function address
    each slot resolves to, for the chain-walk identity compare."""

    def __init__(self, vtable, slot_fn):
        if type(vtable) is bool or type(vtable) is float or (isinstance(vtable, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(vtable) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("vtable must be exact")
        _exact_dict(slot_fn, "slot_fn")
        self.vtable = vtable
        self.slot_fn = dict(slot_fn)
        self.target = None  # +0x20 shared_ptr<SystemClock> target
        self.config_flag = 0  # the AreEquivalent config flag
        self.name = None  # slot 14 (Name), None when the slot is null
        self.secondary_name = ""  # slot 18
        self.options = {}  # the Configurable options map
        self.deeper_check = None  # AreEquivalent hook for flag > 2

    def call_slot(self, slot, *args):
        """Call the vtable slot. Entries are bound callables taking
        only the call arguments (self is already bound)."""
        _exact_int(slot, "slot", 1 << 512, -(1 << 512))
        fn = self.vtable.get(slot)
        if fn is None:
            raise ValueError("null vtable slot %d" % slot)
        return fn(*args)

    def slot_ptr(self, slot):
        """The function address the clock's vtable holds at `slot`,
        or None when the slot is null. Used by the chain-walk
        identity compare against the GOT canonicals."""
        _exact_int(slot, "slot", 1 << 512, -(1 << 512))
        entry = self.slot_fn.get(slot)
        return entry[0] if entry else None


class PosixClock(Clock):
    """The default clock (vtable 0x64ce930). Its time methods are
    the leaves the wrapper chain-walk lands on."""

    def __init__(self, now_micros=1_000_000, now_nanos=1_000_000_000):
        _exact_int(now_micros, "now_micros", 1 << 512, -(1 << 512))
        _exact_int(now_nanos, "now_nanos", 1 << 512, -(1 << 512))
        super().__init__({}, {})
        self.name = "DefaultClock"
        self.secondary_name = "PosixClock"
        self._now_micros = now_micros
        self._now_nanos = now_nanos
        self.slept_micros = 0
        self.vtable = {
            5: self._prepare_options,
            12: self._serialize_options,
            14: lambda: self.name,
            15: lambda: self.name,
            16: self._is_instance_of,
            17: lambda: None,
            18: lambda: self.secondary_name,
            19: lambda: self._now_micros,
            20: lambda: self._now_nanos,
            21: lambda: self._now_micros,
            22: lambda: self._now_nanos,
            23: self._sleep,
            24: lambda: self._now_micros,
            25: lambda status_out: "PosixClock time",
        }
        self.slot_fn = dict(POSIX_SLOTS)
        for slot in (2, 3, 4, 6, 7, 8, 9, 10, 11, 13):
            self.slot_fn[slot] = WRAPPER_SLOTS[slot]

    def _prepare_options(self, config):
        if type(config) is bool or type(config) is float or (isinstance(config, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(config) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("config must be exact")
        return Status(True)

    def _serialize_options(self, config, prefix):
        if type(config) is bool or type(config) is float or (isinstance(config, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(config) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("config must be exact")
        _exact_str(prefix, "prefix")
        return Status(True)

    def _is_instance_of(self, name):
        _exact_str(name, "name")
        return name in ("DefaultClock", "PosixClock")

    def _sleep(self, micros):
        _exact_int(micros, "micros", 1 << 512, -(1 << 512))
        self.slept_micros += micros
        self._now_micros += micros
        self._now_nanos += micros * 1000


def default_clock_accessor():
    """The accessor 0x5fe2680: returns the process default PosixClock."""
    return PosixClock()


class SystemClockWrapper(Clock):
    """The wrapper (vtable 0x64cdd88, 0x30 bytes). The +0x20 target
    is a shared_ptr: `target` here is the wrapped Clock, or None."""

    def __init__(self, target=None):
        if type(target) is bool or type(target) is float or (isinstance(target, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(target) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("target must be exact")
        super().__init__({}, {})
        self.target = target
        self.name = None  # slot 14 is null in the wrapper vtable
        self.secondary_name = ""  # slot 18 returns ""
        self.vtable = {
            2: self._get_option,
            3: self._are_equivalent,
            4: lambda: "",
            5: self._prepare_options,
            6: lambda config: Status(True),  # ValidateOptions hook
            7: lambda: self.options,
            8: lambda: Status(True),
            9: lambda config: Status(True),  # ConfigureOptions hook
            10: lambda name, value: Status(True),  # ParseOption hook
            11: lambda other: True,  # OptionsAreEqual hook
            12: self._serialize_options,
            13: lambda name: name,  # GetOptionName hook
            15: self._get_id,
            16: self._is_instance_of,
            17: lambda: self.target,
            18: lambda: "",
            19: self._now_micros,
            20: self._forward_20,
            21: self._forward_21,
            22: self._forward_22,
            23: self._sleep,
            24: self._get_current_time,
            25: self._time_to_string,
        }
        self.slot_fn = dict(WRAPPER_SLOTS)

    # -- Configurable/Customizable slots --------------------------------

    def _get_option(self, name):
        """Slot 2 GetOption: the "id" fast path. Name length 2 with
        bytes "id" (0x6469) calls slot 15 (GetId) on this and returns
        the id string with an OK Status; any other name goes to the
        generic path 0x6099030 (modelled as a miss)."""
        _exact_str(name, "name")
        if len(name) == 2 and name == "id":
            return self._get_id(), Status(True)
        return None, Status(False, "unknown option")

    def _are_equivalent(self, other):
        """Slot 3 AreEquivalent: config flag <= 1 or this == other
        returns 1; a null other returns 0; otherwise memcmp the two
        GetId() strings. Equal ids with flag <= 2 return 1; equal
        ids with flag > 2 tail-jump to the deeper check 0x60996a0
        (the hook); different ids write "id" into the out string
        and return 0."""
        if type(other) is bool or type(other) is float or (isinstance(other, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(other) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("other must be exact")
        if self.config_flag <= 1 or self is other:
            return 1, ""
        if other is None:
            return 0, ""
        mine = self.call_slot(15)
        theirs = other.call_slot(15)
        if mine != theirs:
            return 0, "id"
        if self.config_flag <= 2:
            return 1, ""
        if self.deeper_check is not None:
            return self.deeper_check(self, other), ""
        return 1, ""

    def _prepare_options(self, config):
        """Slot 5 PrepareOptions: when the wrapper target (+0x20)
        is null, install the default PosixClock via the accessor
        0x5fe2680 with shared_ptr refcounting, then call the base
        Configurable::PrepareOptions 0x6095e70."""
        if type(config) is bool or type(config) is float or (isinstance(config, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(config) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("config must be exact")
        if self.target is None:
            self.target = default_clock_accessor()
        return Status(True)

    def _get_id(self):
        """Slot 15 GetId: calls slot 14 (Name) on this and builds a
        std::string from the result via 0x5d32940. A bare wrapper's
        slot 14 is null, so a bare wrapper has no id of its own:
        the id comes from the wrapped clock's Name when one is
        installed (see the open unknown in the packet README)."""
        if self.name is not None:
            return self.name
        if self.target is not None:
            return self.target.call_slot(15)
        return ""

    def _is_instance_of(self, name):
        """Slot 16 IsInstanceOf: the wrapper answers for its own
        names and defers to the wrapped clock otherwise."""
        _exact_str(name, "name")
        if name in ("SystemClockWrapper",):
            return True
        if self.target is not None:
            return self.target.call_slot(16, name)
        return False

    def _serialize_options(self, config, prefix):
        """Slot 12 SerializeOptions: serializes via the base
        Customizable::SerializeOptions 0x609de80, then, when a
        wrapped clock is installed, checks it against the default
        clock (its slot 16 IsInstanceOf against "DefaultClock",
        compared with the GOT slot 0x64eceb8) to decide whether the
        wrapped clock's serialization is emitted. The exact branch
        outcome is open; the model emits the wrapped identity when
        the target is present and is not the default clock."""
        if type(config) is bool or type(config) is float or (isinstance(config, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(config) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("config must be exact")
        _exact_str(prefix, "prefix")
        if self.target is None:
            return Status(True), prefix
        if self.target.call_slot(16, "DefaultClock"):
            return Status(True), prefix
        return Status(True), prefix + "/" + self.target.call_slot(15)

    # -- time-method dispatch -------------------------------------------

    def _chain(self, slot):
        """The chain-walk list: this wrapper followed by the wrapped
        clocks, outermost first. The binary unrolls 8 levels and
        calls the 9th unconditionally when all 8 match."""
        _exact_int(slot, "slot", 1 << 512, -(1 << 512))
        chain = [self]
        node = self.target
        while node is not None and len(chain) < 9:
            chain.append(node)
            node = getattr(node, "target", None)
        return chain

    def _chain_walk(self, slot, *args):
        """Slots 19/23/24: walk the chain; the first level whose
        slot pointer differs from the GOT canonical is called; when
        all 8 compared levels match, the 9th level's slot is called
        unconditionally (a 9th-level canonical re-walks from there,
        exactly as the binary does). A chain that ends before any
        level differs has no defined target in the binary either,
        so the model raises."""
        _exact_int(slot, "slot", 1 << 512, -(1 << 512))
        _, canonical = CHAIN_CANONICAL[slot]
        chain = self._chain(slot)
        for level in chain[:8]:
            if level.slot_ptr(slot) != canonical:
                return level.call_slot(slot, *args)
        if len(chain) < 9:
            raise ValueError(
                "chain-walk ran off the end of the chain at slot %d" % slot)
        return chain[8].call_slot(slot, *args)

    def _now_micros(self):
        return self._chain_walk(19)

    def _sleep(self, micros):
        _exact_int(micros, "micros", 1 << 512, -(1 << 512))
        return self._chain_walk(23, micros)

    def _get_current_time(self):
        return self._chain_walk(24)

    def _forward_20(self):
        """Slot 20: mov 0x20(%rdi),%rdi; jmp *0xa0(%rax) -- tail-jump
        to the wrapped clock's slot 20 (NowNanos)."""
        return self.target.call_slot(20)

    def _forward_21(self):
        """Slot 21: jmp *0xa8(%rax) -- the wrapped clock's CPUMicros."""
        return self.target.call_slot(21)

    def _forward_22(self):
        """Slot 22: jmp *0xb0(%rax) -- the wrapped clock's CPUNanos."""
        return self.target.call_slot(22)

    def _time_to_string(self, status_out):
        """Slot 25: calls the wrapped clock's slot 25 with
        (Status-out, this)."""
        if type(status_out) is bool or type(status_out) is float or (isinstance(status_out, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(status_out) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("status_out must be exact")
        return self.target.call_slot(25, status_out)


class EmulatedSystemClock(SystemClockWrapper):
    """The emulated clock (vtable 0x64d1650): shares the wrapper's
    slots 2-13, 15-18 and 25 and overrides 0, 1, 14 and 19-24. Its
    extra state is the emulated offset at +0x40, the sleep counter
    at +0x38, the CPU counter at +0x3c and the flags at +0x48/+0x49."""

    def __init__(self, target=None):
        if type(target) is bool or type(target) is float or (isinstance(target, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(target) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("target must be exact")
        super().__init__(target)
        self.name = "TimeEmulatedSystemClock"
        self.emulated_offset = 0  # +0x40
        self.sleep_count = 0  # +0x38
        self.cpu_count = 0  # +0x3c
        self.frozen = False  # flag +0x48: emulated time is frozen
        self.sleep_advances = False  # flag +0x49
        self.vtable.update({
            14: lambda: self.name,
            19: self._emu_now_micros,
            20: self._emu_now_nanos,
            21: self._emu_cpu_micros,
            22: self._emu_cpu_nanos,
            23: self._emu_sleep,
            24: self._emu_get_current_time,
        })
        for slot, entry in EMULATED_OVERRIDES.items():
            self.slot_fn[slot] = entry

    def _emu_now_micros(self):
        """Slot 19: flag +0x48 set -> return *(node+0x40); else the
        wrapped slot 19 plus *(node+0x40)."""
        if self.frozen:
            return self.emulated_offset
        return self.target.call_slot(19) + self.emulated_offset

    def _emu_now_nanos(self):
        """Slot 20: same, but the offset is scaled by 1000."""
        if self.frozen:
            return self.emulated_offset * 1000
        return self.target.call_slot(20) + self.emulated_offset * 1000

    def _emu_cpu_micros(self):
        """Slot 21: lock addl $1, +0x3c, then forward to wrapped
        slot 21."""
        self.cpu_count += 1
        return self.target.call_slot(21)

    def _emu_cpu_nanos(self):
        """Slot 22: lock addl $1, +0x3c, then forward to wrapped
        slot 22."""
        self.cpu_count += 1
        return self.target.call_slot(22)

    def _emu_sleep(self, micros):
        """Slot 23: lock addl $1, +0x38 and lock add %rax, +0x40
        (the slept time accumulates into the emulated offset), then
        the wrapped slot 23 runs. The +0x48/+0x49 flags are also
        read here; their exact role in Sleep is open, so the model
        accumulates unconditionally and records the flags as an
        open unknown."""
        _exact_int(micros, "micros", 1 << 512, -(1 << 512))
        self.sleep_count += 1
        self.emulated_offset += micros
        return self.target.call_slot(23, micros)

    def _emu_get_current_time(self):
        """Slot 24: the emulated GetCurrentTime (315 B); it reads
        the emulated offset and the flags the same way slot 19
        does and otherwise follows the wrapped slot 24."""
        if self.frozen:
            return self.emulated_offset
        return self.target.call_slot(24) + self.emulated_offset
