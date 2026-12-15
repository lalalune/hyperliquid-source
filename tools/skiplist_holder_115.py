"""Model of node #115's memtable-factory record holders.

Ground: research/work-items/RE-001-skiplist-holder-115/ (PR #3263
follow-up). All addresses are node #115 virtual addresses; the
target digest is a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

The pinned behaviour, end to end:
  * The 0x28-byte `rocksdb::SkipListFactory` holder (ctor 0x6064440)
    carries a record vector at +0x08 and registers exactly one
    record {"SkipListFactoryOptions", a, 0x6505c40}; `a` is the
    ctor's second argument.
  * The 0x40-byte `rocksdb::(anonymous namespace)::HashLinkListRepFactory`
    holder (ctor 0x605F150) registers one record
    {"HashLinkListRepFactoryOptions", a, 0x6505b80}.
  * The options object holds the SkipListFactory as an inline
    shared_ptr at +0x128 (object) / +0x130 (control): a separate
    0x18-byte `_Sp_counted_ptr` control (base init 0x60B3C30) or a
    0x38-byte `_Sp_counted_ptr_inplace<SkipListFactory>` control
    (replacement in 0x5D946B0). Both start {use=1, weak=1}.
  * The replacement rebuilds the holder only when the current
    factory's Name() (vtable slot 14) is exactly 22 chars and
    equals "HashSkipListRepFactory" or "HashLinkListRepFactory";
    either hash factory is normalised to a plain SkipListFactory.
  * The ":" setters (0x61935B0 skip_list, 0x6193390
    hash_linkedlist) parse the substring after ":" as a decimal
    (K/M/G/T suffixes, via 0x61D1540) and install the fresh
    factory at *rbp+0x00, destroying the old one through its
    vtable slot 1. With no ":" the skip_list setter builds the
    default holder (a=0); the hash setter builds with 50000.
"""

# --- Constants pinned from the binary -------------------------------------

NODE115_DIGEST = (
    "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301"
)

SKIPLIST_FACTORY_VTABLE = 0x64D27B0
SKIPLIST_FACTORY_TYPEINFO = "N7rocksdb15SkipListFactoryE"
SKIPLIST_FACTORY_NAME = "SkipListFactory"          # vtable slot 14 (0x6062F70)
SKIPLIST_FACTORY_SHORT_ID = "skip_list"            # vtable slot 18 (0x6062F80)
SKIPLIST_RECORD_KEY = "SkipListFactoryOptions"     # 22 chars
SKIPLIST_RECORD_B = 0x6505C40  # BSS address; no file bytes, no RELATIVE record
SKIPLIST_HOLDER_SIZE = 0x28

HASH_FACTORY_VTABLE = 0x64D2230
HASH_FACTORY_TYPEINFO = "*N7rocksdb12_GLOBAL__N_122HashLinkListRepFactoryE"
HASH_FACTORY_NAME = "HashLinkListRepFactory"  # vtable slot 14 (0x605EA40)
HASH_FACTORY_RECORD_KEY = "HashLinkListRepFactoryOptions"  # 29 chars
HASH_RECORD_B = 0x6505B80  # BSS address; no file bytes, no RELATIVE record
HASH_HOLDER_SIZE = 0x40

# Shared_ptr control blocks for the options +0x128/+0x130 pair.
SEPARATE_CONTROL_VTABLE = 0x64D3780  # _Sp_counted_ptr<SkipListFactory*>
SEPARATE_CONTROL_TYPEINFO = (
    "St15_Sp_counted_ptrIPN7rocksdb15SkipListFactoryE"
    "LN9__gnu_cxx12_Lock_policyE2EE"
)
SEPARATE_CONTROL_SIZE = 0x18
INPLACE_CONTROL_VTABLE = 0x64C9C00  # _Sp_counted_ptr_inplace<SkipListFactory>
INPLACE_CONTROL_SIZE = 0x38
REFCOUNT_ONE_ONE = 0x100000001  # {use=1, weak=1} as one qword

# Replacement gate (0x5D946B0): the two compared names.
GATE_NAME_A = "HashSkipListRepFactory"   # 22 chars
GATE_NAME_B = "HashLinkListRepFactory"   # 22 chars
GATE_LENGTH = 0x16  # 22

# ":" setter defaults.
SKIP_DEFAULT_A = 0
HASH_DEFAULT_VALUE = 50000        # 0xC350
HASH_FIXED_ARGS = (0, 0x1000, 1, 0x100)  # (rsi, rdx, rcx, r8) to 0x605F150

# Registry entries built by 0x6195290.
REGISTRY = {
    "skip_list": {
        "long_name": "SkipListFactory",
        "setter": 0x61935B0,
        "accessor": 0x6192860,
        "accessor_index0": 0x64D65D8,
    },
    "hash_linkedlist": {
        "long_name": "HashLinkListRepFactory",
        "setter": 0x6193390,
        "accessor": 0x6192890,
        "accessor_index0": 0x64D65E8,
    },
}

# Vtable slot tables (offsets are from the vtable address; values
# are the RELATIVE addends in relocations.txt). The inplace
# control's slot 5 is a raw 0 with no RELATIVE record, so it is
# recorded separately and is not in the table below.
VTABLE_SLOTS = {
    0x64D27B0: {  # rocksdb::SkipListFactory (23 slots)
        0x00: 0x60633A0, 0x08: 0x6063430, 0x10: 0x609D760,
        0x18: 0x609DC40, 0x20: 0x5D32560, 0x28: 0x6095E70,
        0x30: 0x6096790, 0x38: 0x5D2E090, 0x40: 0x60956F0,
        0x48: 0x609D0E0, 0x50: 0x60986B0, 0x58: 0x6095710,
        0x60: 0x609DE80, 0x68: 0x609D980, 0x70: 0x6062F70,  # slot 14: Name
        0x78: 0x6063970, 0x80: 0x5D2E770, 0x88: 0x5D2CA00,
        0x90: 0x6062F80,  # slot 18: short id "skip_list"
        0x98: 0x6063640,  # slot 19: transient consumer
        0xA0: 0x5F04D90, 0xA8: 0x6062F90, 0xB0: 0x6062FA0,
    },
    0x64D2230: {  # HashLinkListRepFactory (23 slots)
        0x00: 0x605EEE0, 0x08: 0x605EF70, 0x10: 0x609D760,
        0x18: 0x609DC40, 0x20: 0x5D32560, 0x28: 0x6095E70,
        0x30: 0x6096790, 0x38: 0x5D2E090, 0x40: 0x60956F0,
        0x48: 0x609D0E0, 0x50: 0x60986B0, 0x58: 0x6095710,
        0x60: 0x609DE80, 0x68: 0x609D980, 0x70: 0x605EA40,  # slot 14: Name
        0x78: 0x5D32A30, 0x80: 0x5D2E770, 0x88: 0x5D2CA00,
        0x90: 0x605EA50, 0x98: 0x605EB40, 0xA0: 0x5F04D90,
        0xA8: 0x605E920, 0xB0: 0x605E930,
    },
    0x64D3780: {  # _Sp_counted_ptr<SkipListFactory*> (5 slots)
        0x00: 0x60B1DC0, 0x08: 0x60B1E40, 0x10: 0x60B1E10,
        0x18: 0x60B1E50, 0x20: 0x60B1E30,
    },
    0x64C9C00: {  # _Sp_counted_ptr_inplace<SkipListFactory> (5 RELATIVE)
        0x00: 0x5D89720, 0x08: 0x5D897C0, 0x10: 0x5D89750,
        0x18: 0x5D89AC0, 0x20: 0x5D89E30,
    },
}
INPLACE_CONTROL_SLOT5_RAW_ZERO = True  # slot 5 at 0x64C9C28: raw 0

# Typeinfo pointers: vtable-0x08 -> typeinfo, typeinfo+0x08 -> name.
TYPEINFO_POINTERS = {
    0x64D27B0: 0x64D25A8,
    0x64D2230: 0x64D2068,
    0x64D3780: 0x64D3728,
    0x64C9C00: 0x64C99C0,
}
TYPEINFO_NAME_POINTERS = {
    0x64D25A8: 0x975160,
    0x64D2068: 0x975020,
    0x64D3728: 0x978540,
    0x64C99C0: 0x96D980,
}
# Typeinfo name strings at those addresses (as stored in the binary;
# the hash factory's name carries a leading '*' byte).
TYPEINFO_NAMES = {
    0x975160: "N7rocksdb15SkipListFactoryE",
    0x975020: "*N7rocksdb12_GLOBAL__N_122HashLinkListRepFactoryE",
    0x978540: "St15_Sp_counted_ptrIPN7rocksdb15SkipListFactoryE"
              "LN9__gnu_cxx12_Lock_policyE2EE",
    0x96D980: "St23_Sp_counted_ptr_inplaceIN7rocksdb15SkipListFactoryE"
              "SaIvELN9__gnu_cxx12_Lock_policyE2EE",
}

# Decimal suffix shifts of the 0x61D1540 parser (pinned in #3237/#3251).
SUFFIX_SHIFTS = {"K": 10, "M": 20, "G": 30, "T": 40}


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
    _exact_int(GATE_LENGTH, "gate length", 1 << 512, -(1 << 512))
    _exact_str(GATE_NAME_A, "gate name a")
    _exact_str(GATE_NAME_B, "gate name b")
    _exact_int(HASH_DEFAULT_VALUE, "hash default value", 1 << 512, -(1 << 512))
    _exact_str(HASH_FACTORY_NAME, "hash factory name")
    _exact_str(HASH_FACTORY_RECORD_KEY, "hash factory record key")
    _exact_str(HASH_FACTORY_TYPEINFO, "hash factory typeinfo")
    _exact_int(HASH_FACTORY_VTABLE, "hash factory vtable", 1 << 512, -(1 << 512))
    _exact_tuple(HASH_FIXED_ARGS, "hash fixed args")
    _exact_pinned(HASH_FIXED_ARGS, "hash fixed args")
    _exact_int(HASH_HOLDER_SIZE, "hash holder size", 1 << 512, -(1 << 512))
    _exact_int(HASH_RECORD_B, "hash record b", 1 << 512, -(1 << 512))
    _exact_int(INPLACE_CONTROL_SIZE, "inplace control size", 1 << 512, -(1 << 512))
    _exact_bool(INPLACE_CONTROL_SLOT5_RAW_ZERO, "inplace control slot5 raw zero")
    _exact_int(INPLACE_CONTROL_VTABLE, "inplace control vtable", 1 << 512, -(1 << 512))
    _exact_str(NODE115_DIGEST, "node115 digest")
    _exact_int(REFCOUNT_ONE_ONE, "refcount one one", 1 << 512, -(1 << 512))
    _exact_dict(REGISTRY, "registry")
    _exact_pinned(REGISTRY, "registry")
    _exact_int(SEPARATE_CONTROL_SIZE, "separate control size", 1 << 512, -(1 << 512))
    _exact_str(SEPARATE_CONTROL_TYPEINFO, "separate control typeinfo")
    _exact_int(SEPARATE_CONTROL_VTABLE, "separate control vtable", 1 << 512, -(1 << 512))
    _exact_str(SKIPLIST_FACTORY_NAME, "skiplist factory name")
    _exact_str(SKIPLIST_FACTORY_SHORT_ID, "skiplist factory short id")
    _exact_str(SKIPLIST_FACTORY_TYPEINFO, "skiplist factory typeinfo")
    _exact_int(SKIPLIST_FACTORY_VTABLE, "skiplist factory vtable", 1 << 512, -(1 << 512))
    _exact_int(SKIPLIST_HOLDER_SIZE, "skiplist holder size", 1 << 512, -(1 << 512))
    _exact_int(SKIPLIST_RECORD_B, "skiplist record b", 1 << 512, -(1 << 512))
    _exact_str(SKIPLIST_RECORD_KEY, "skiplist record key")
    _exact_int(SKIP_DEFAULT_A, "skip default a", 1 << 512, -(1 << 512))
    _exact_dict(SUFFIX_SHIFTS, "suffix shifts")
    _exact_pinned(SUFFIX_SHIFTS, "suffix shifts")
    _exact_dict(TYPEINFO_NAMES, "typeinfo names")
    _exact_pinned(TYPEINFO_NAMES, "typeinfo names")
    _exact_dict(TYPEINFO_NAME_POINTERS, "typeinfo name pointers")
    _exact_pinned(TYPEINFO_NAME_POINTERS, "typeinfo name pointers")
    _exact_dict(TYPEINFO_POINTERS, "typeinfo pointers")
    _exact_pinned(TYPEINFO_POINTERS, "typeinfo pointers")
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


def _text(value, name):
    _exact_str(value, "value")
    _exact_str(name, "name")
    if type(value) is not str:
        raise ValueError("%s must be exact text" % name)
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        raise ValueError("%s must be exact text" % name)
    return value


# --- Records ---------------------------------------------------------------

class Record:
    """One 0x30-byte record {key: str, a: u64, b: u64}."""

    SIZE = 0x30

    def __init__(self, key, a, b):
        _exact_str(key, "key")
        _exact_int(a, "a", 1 << 512, -(1 << 512))
        _exact_int(b, "b", 1 << 512, -(1 << 512))
        self.key = _text(key, "record key")
        self.a = _exact(a, "record a")
        self.b = _exact(b, "record b")

    def __eq__(self, other):
        return (isinstance(other, Record) and self.key == other.key
                and self.a == other.a and self.b == other.b)

    def __repr__(self):
        return "Record(key=%r, a=%#x, b=%#x)" % (self.key, self.a, self.b)


def skiplist_record(a):
    """The record the SkipListFactory ctor registers."""
    _exact_int(a, "a", 1 << 512, -(1 << 512))
    return Record(SKIPLIST_RECORD_KEY, a, SKIPLIST_RECORD_B)


def hashlink_record(a):
    """The record the HashLinkListRepFactory ctor registers."""
    _exact_int(a, "a", 1 << 512, -(1 << 512))
    return Record(HASH_FACTORY_RECORD_KEY, a, HASH_RECORD_B)


class Holder:
    """A factory holder object: vtable, record vector, +0x20 field."""

    def __init__(self, vtable, size, records):
        _exact_int(vtable, "vtable", 1 << 512, -(1 << 512))
        _exact_int(size, "size", 1 << 512, -(1 << 512))
        if type(records) not in (list, tuple):
            raise ValueError("records must be an exact list or tuple")
        self.vtable = _exact(vtable, "vtable")
        self.size = _exact(size, "holder size")
        # Snapshot the vector, validating each record's fields.
        self.records = []
        for record in records:
            if not isinstance(record, Record):
                raise ValueError("records must be Record values")
            self.records.append(Record(record.key, record.a, record.b))

    @property
    def field_0x20(self):
        """The record's `a` field lives at holder+0x20."""
        return self.records[0].a if self.records else None


def build_skiplist_holder(a):
    """0x6064440: a 0x28-byte SkipListFactory with one record."""
    _exact_int(a, "a", 1 << 512, -(1 << 512))
    _exact_tables()
    return Holder(SKIPLIST_FACTORY_VTABLE, SKIPLIST_HOLDER_SIZE,
                  [skiplist_record(a)])


def build_hashlink_holder(value, rsi=0, rdx=0x1000, rcx=1, r8=0x100):
    """0x605F150: a 0x40-byte HashLinkListRepFactory with one record.

    Layout: +0x20 = value, +0x28 = r8, +0x30 = rsi, +0x38 = rdx,
    +0x3c = rcx (low byte).
    """
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    _exact_int(rsi, "rsi", 1 << 512, -(1 << 512))
    _exact_int(rdx, "rdx", 1 << 512, -(1 << 512))
    _exact_int(rcx, "rcx", 1 << 512, -(1 << 512))
    _exact_int(r8, "r8", 1 << 512, -(1 << 512))
    _exact_tables()
    # +0x28/+0x30 are qwords, +0x38 a dword, +0x3c a byte.
    r8 = _exact(r8, "field +0x28")
    rsi = _exact(rsi, "field +0x30")
    rdx = _exact(rdx, "field +0x38", 0xFFFFFFFF)
    rcx = _exact(rcx, "field +0x3c", 0xFF)
    holder = Holder(HASH_FACTORY_VTABLE, HASH_HOLDER_SIZE,
                    [hashlink_record(value)])
    holder.field_0x28 = r8
    holder.field_0x30 = rsi
    holder.field_0x38 = rdx
    holder.field_0x3c = rcx
    return holder


# --- Shared_ptr installation (options +0x128/+0x130) ------------------------

def _validate_holder(holder):
    _exact_obj(holder, "holder")
    if not isinstance(holder, Holder):
        raise ValueError("holder must be a Holder")
    _exact(holder.vtable, "vtable")
    _exact(holder.size, "holder size")
    for record in holder.records:
        if not isinstance(record, Record):
            raise ValueError("records must be Record values")
        _text(record.key, "record key")
        _exact(record.a, "record a")
        _exact(record.b, "record b")
    return holder


class SharedPtrSlot:
    """The inline shared_ptr pair {object at +0x128, control at +0x130}."""

    def __init__(self):
        self.object = None
        self.control = None  # (vtable, size, counts_qword, embedded_object)

    def install_separate(self, holder):
        """Base init: 0x18-byte control pointing at the heap holder."""
        _exact_obj(holder, "holder")
        holder = _validate_holder(holder)
        self.object = holder
        self.control = (SEPARATE_CONTROL_VTABLE, SEPARATE_CONTROL_SIZE,
                        REFCOUNT_ONE_ONE, holder)
        return self

    def install_inplace(self, holder):
        """Replacement: 0x38-byte inplace control, holder at +0x10."""
        _exact_obj(holder, "holder")
        holder = _validate_holder(holder)
        self.object = holder
        self.control = (INPLACE_CONTROL_VTABLE, INPLACE_CONTROL_SIZE,
                        REFCOUNT_ONE_ONE, holder)
        return self

    def release_old(self):
        """0x5D350C0 on the old control when non-null (no-op here:
        the model tracks only that the release was invoked)."""
        if self.control is None:
            return False
        self.control = None
        return True


def replacement_gate_passes(name):
    """The 0x5D946B0 name gate. `name` is the current factory's
    Name() string. Returns True only when the rebuild runs.

    The gate compares min(len(name), 22) bytes against each literal
    and additionally requires len(name) == 22. Either 22-char hash
    factory name passes: "HashSkipListRepFactory" (0x432031) or
    "HashLinkListRepFactory" (0x43a3e1).
    """
    if name is not None:
        _exact_str(name, "name")
    if name is None:
        return False
    name = _text(name, "factory name")
    length = len(name)
    if length != GATE_LENGTH:
        return False
    window = min(length, GATE_LENGTH)
    return (name[:window] == GATE_NAME_A[:window]
            or name[:window] == GATE_NAME_B[:window])


# --- Decimal parse (0x61D1540, via stub 0x61D1EF0) --------------------------

def parse_decimal(text):
    """Parse a decimal integer with an optional K/M/G/T suffix.

    Mirrors the 0x61D1540 behaviour pinned in #3237/#3251: leading
    digits, one optional suffix character shifting the value,
    throw on no digits or overflow. Returns the integer value.
    """
    _exact_str(text, "text")
    text = _text(text, "decimal text")
    # ASCII digits only: str.isdigit/int() would also accept
    # unicode decimal digits the native parser never sees.
    if not text or not ("0" <= text[0] <= "9"):
        raise ValueError("no digits in %r" % text)
    i = 0
    value = 0
    while i < len(text) and "0" <= text[i] <= "9":
        value = value * 10 + int(text[i])
        if value > 0xFFFFFFFFFFFFFFFF:
            raise ValueError("overflow in %r" % text)
        i += 1
    if i < len(text):
        suffix = text[i]
        if suffix not in SUFFIX_SHIFTS:
            raise ValueError("bad suffix %r in %r" % (suffix, text))
        value <<= SUFFIX_SHIFTS[suffix]
        if value > 0xFFFFFFFFFFFFFFFF:
            raise ValueError("overflow in %r" % text)
        i += 1
    if i != len(text):
        raise ValueError("trailing characters in %r" % text)
    return value


# --- ":" setters ------------------------------------------------------------

def _validate_slot(slot):
    _exact_list(slot, "slot")
    # The slot and its current holder validate before any parse,
    # build or destroy, so a refused setter mutates nothing.
    if type(slot) is not list or len(slot) != 1:
        raise ValueError("slot must be a one-element list")
    old = slot[0]
    if old is not None:
        _validate_holder(old)
    return old


def split_colon(text):
    """basic_string::find(":") then substr after it. Returns
    (found, head, tail). Raises ValueError (out_of_range,
    "basic_string::substr") when the tail start is past the end.
    """
    _exact_str(text, "text")
    text = _text(text, "setter text")
    pos = text.find(":")
    if pos == -1:
        return False, text, None
    if pos + 1 > len(text):
        raise ValueError("basic_string::substr")
    return True, text[:pos], text[pos + 1:]


def setter_skip(text, slot):
    """0x61935B0: build a SkipListFactory holder from `text` and
    install it at slot[0], destroying the old holder through its
    vtable slot 1. `slot` is a one-element list holding the current
    holder (or None). Returns the new holder."""
    _exact_str(text, "text")
    _exact_list(slot, "slot")
    _exact_tables()
    old = _validate_slot(slot)
    found, _head, tail = split_colon(text)
    value = parse_decimal(tail) if found else SKIP_DEFAULT_A
    new = build_skiplist_holder(value)
    slot[0] = new
    if old is not None:
        old.destroyed_via_slot1 = True
    return new


def setter_hash(text, slot):
    """0x6193390: build a HashLinkListRepFactory from `text` and
    install it at slot[0], destroying the old one through its
    vtable slot 1."""
    _exact_str(text, "text")
    _exact_list(slot, "slot")
    _exact_tables()
    old = _validate_slot(slot)
    found, _head, tail = split_colon(text)
    value = parse_decimal(tail) if found else HASH_DEFAULT_VALUE
    rsi, rdx, rcx, r8 = HASH_FIXED_ARGS
    new = build_hashlink_holder(value, rsi=rsi, rdx=rdx, rcx=rcx, r8=r8)
    slot[0] = new
    if old is not None:
        old.destroyed_via_slot1 = True
    return new


# --- Registry accessors -----------------------------------------------------

def accessor(skip, index, value=None):
    """0x6192860 (skip=True) / 0x6192890: (out, value, index).
    index 0 stores a constant address; index 1 stores `value`;
    anything else stores nothing. Always returns 0."""
    _exact_bool(skip, "skip")
    _exact_int(index, "index", 1 << 512, -(1 << 512))
    if value is not None:
        _exact_int(value, "value", 1 << 512, -(1 << 512))
    _exact_tables()
    if type(skip) is not bool:
        raise ValueError("skip selector must be exact")
    index = _exact(index, "accessor index", 0xFFFFFFFF)
    entry = REGISTRY["skip_list" if skip else "hash_linkedlist"]
    if index == 0:
        return entry["accessor_index0"]
    if index == 1:
        return value
    return None
