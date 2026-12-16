"""Model of the node #115 canonical-identity chain walk.

The canonical continuation 0x5d4b100 is virtual slot 24
(offset 0xc0) of the rocksdb::SystemClockWrapper vtable at
0x64cdd88 (installed at 0x64cde48 by a RELATIVE record, and
in the GOT slot 0x64ed3e8). Four routines take the
canonical's address with lea and unroll its chain walk
inline instead of calling it:

  site A 0x5dc9d70: 11 levels compared, 12th level's slot 24
    called; chain head *(arg+8)+0x210 after a SIMD sum over
    a pointer range's +0x10 fields.
  site B 0x5e18d20: 9 levels compared, 10th level's slot 24
    called; chain head *(obj+0x240) behind an entry gate.
  site C 0x5f7d7d0: 11 levels compared, 12th level's slot 24
    called; chain head *(arg2+0x210) after a prologue sync.
  site D 0x5f865d0: 11 levels compared, 12th level's slot 24
    called; chain head is arg4, after a stack config build.

The walk rule is the same in all four and in the canonical
itself (#3322): compare each level's vtable slot 24 against
the canonical; the first level whose slot 24 differs has
THAT slot called; if every compared level matches, advance
one more node and call its slot 24 unconditionally. The
slot-24 contract is (bool_out, node, value_out): the callee
fills a Status-shaped triple {u32 code, u16 code2, ptr} at
bool_out and the value at value_out.

EmulatedSystemClock (vtable 0x64d1650) overrides slot 24
with 0x6025eb0, so the walk is a dynamic-dispatch probe:
a chain of plain wrappers resolves through the canonical,
a chain reaching an emulated clock resolves through
0x6025eb0, which answers from its own node (+0x48 flag,
+0x30 value, +0x40 scaled add) or recurses down the chain.

Chain nodes are modelled as dicts {'slot24': callable |
None, 'next': node id | None, 'flag48': bool, 'v30': int,
'v40': int}; slot24 None means the canonical 0x5d4b100.
A null chain link where the binary would dereference it is
a model error (ValueError), matching the binary faulting.
"""

CANONICAL = 0x5D4B100
RESOLVER = 0x5F074E0
SLOT24 = 0xC0
CHAIN_LINK = 0x20

WRAPPER_VTABLE = 0x64CDD88
WRAPPER_VTABLE_HEADER = 0x64CDD78
WRAPPER_SLOT24_ADDR = 0x64CDE48
WRAPPER_TYPEINFO = 0x64CD960
GOT_CANONICAL_SLOT = 0x64ED3E8

EMULATED_VTABLE = 0x64D1650
EMULATED_SLOT24 = 0x6025EB0
EMULATED_TYPEINFO = 0x64D1240

# rocksdb::SystemClockWrapper vtable, 26 slots, from the
# RELATIVE records at 0x64cdd88..0x64cde50. None = a null
# slot (slots 0, 1 and 14 hold no RELATIVE record).
WRAPPER_SLOTS = [
    None, None, 0x609D760, 0x609DC40, 0x5D32560, 0x5FCF590,
    0x6096790, 0x5D2E090, 0x60956F0, 0x609D0E0, 0x60986B0,
    0x6095710, 0x5FCDAE0, 0x609D980, None, 0x5D32A30,
    0x5D2E770, 0x5FCC3F0, 0x5D2CA10, 0x5D4D490, 0x5FCC340,
    0x5FCC360, 0x5FCC380, 0x5DD41A0, 0x5D4B100, 0x5FCC3A0,
]

# rocksdb::EmulatedSystemClock vtable, 26 slots, from the
# RELATIVE records at 0x64d1650..0x64d1718. It shares the
# wrapper's slots 2..13, 15..18 and 25, overrides slots 0,
# 1, 14, 19..24.
EMULATED_SLOTS = [
    0x6029110, 0x6029620, 0x609D760, 0x609DC40, 0x5D32560,
    0x5FCF590, 0x6096790, 0x5D2E090, 0x60956F0, 0x609D0E0,
    0x60986B0, 0x6095710, 0x5FCDAE0, 0x609D980, 0x60257A0,
    0x5D32A30, 0x5D2E770, 0x5FCC3F0, 0x5D2CA10, 0x60259E0,
    0x60259A0, 0x6025A30, 0x6025A10, 0x6025B40, 0x6025EB0,
    0x5FCC3A0,
]

# The three FactoryEntry vtables installed by the entry
# thunks 0x5fcc5d0/0x5fcc600/0x5fcc630 (mode 0 arm).
ENTRY_VTABLES = [0x64CD9D0, 0x64CD9E0, 0x64CD9F0]

# Site walk depths: (compared levels, terminal level).
SITE_DEPTHS = {
    "A": (11, 12),
    "B": (9, 10),
    "C": (11, 12),
    "D": (11, 12),
}

# The scaled-add constant in the emulated slot 24
# (0x6025eb0): value += ((0x431bde82d7b634db * v40) >> 64
# >> 18) - sign(v40), all signed arithmetic.
SCALE = 0x431BDE82D7B634DB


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
    _exact_int(CANONICAL, "canonical", 1 << 512, -(1 << 512))
    _exact_int(CHAIN_LINK, "chain link", 1 << 512, -(1 << 512))
    _exact_int(EMULATED_SLOT24, "emulated slot24", 1 << 512, -(1 << 512))
    _exact_list(EMULATED_SLOTS, "emulated slots")
    _exact_pinned(EMULATED_SLOTS, "emulated slots")
    _exact_int(EMULATED_TYPEINFO, "emulated typeinfo", 1 << 512, -(1 << 512))
    _exact_int(EMULATED_VTABLE, "emulated vtable", 1 << 512, -(1 << 512))
    _exact_list(ENTRY_VTABLES, "entry vtables")
    _exact_pinned(ENTRY_VTABLES, "entry vtables")
    _exact_int(GOT_CANONICAL_SLOT, "got canonical slot", 1 << 512, -(1 << 512))
    _exact_int(RESOLVER, "resolver", 1 << 512, -(1 << 512))
    _exact_int(SCALE, "scale", 1 << 512, -(1 << 512))
    _exact_dict(SITE_DEPTHS, "site depths")
    _exact_pinned(SITE_DEPTHS, "site depths")
    _exact_int(SLOT24, "slot24", 1 << 512, -(1 << 512))
    _exact_int(WRAPPER_SLOT24_ADDR, "wrapper slot24 addr", 1 << 512, -(1 << 512))
    _exact_list(WRAPPER_SLOTS, "wrapper slots")
    _exact_pinned(WRAPPER_SLOTS, "wrapper slots")
    _exact_int(WRAPPER_TYPEINFO, "wrapper typeinfo", 1 << 512, -(1 << 512))
    _exact_int(WRAPPER_VTABLE, "wrapper vtable", 1 << 512, -(1 << 512))
    _exact_int(WRAPPER_VTABLE_HEADER, "wrapper vtable header", 1 << 512, -(1 << 512))

def scaled_add(v40):
    """Mirror the imul/sar sequence at 0x6025f92..0x6025fae."""
    _exact_int(v40, "v40", 1 << 512, -(1 << 512))
    _exact_tables()
    product = SCALE * v40  # signed 128-bit product
    high = product >> 64  # arithmetic shift, floor for negatives
    return (high >> 18) + (1 if v40 < 0 else 0)


def fresh_out():
    """The Status-shaped triple a slot-24 callee fills."""
    return {"code": 0, "code2": 0, "ptr": 0}


def fresh_value():
    return {"value": 0}


def emulated_slot24(chain, node_id, out, value, invoked):
    """Mirror 0x6025eb0 (EmulatedSystemClock slot 24).

    Zeroes the out triple. When the node's +0x48 flag is
    set the value is *(node+0x30) and the scaled +0x40 add
    runs. When the flag is clear it recurses to the next
    node's slot 24 with a temp triple, merges the temp
    triple into out, then runs the scaled add when the
    merged bool (code field) is 0.
    """
    _exact_dict(chain, "chain")
    _exact_int(node_id, "node_id", 1 << 512, -(1 << 512))
    _exact_dict(out, "out")
    _exact_dict(value, "value")
    _exact_list(invoked, "invoked")
    invoked.append(node_id)
    node = chain[node_id]
    out["code"] = 0
    out["code2"] = 0
    out["ptr"] = 0
    if node["flag48"]:
        value["value"] = node["v30"]
        value["value"] += scaled_add(node["v40"])
        return out
    nxt = node["next"]
    if nxt is None:
        raise ValueError("emulated slot 24 recursed past the chain end")
    temp_out = fresh_out()
    temp_value = fresh_value()
    call_slot24(chain, nxt, temp_out, temp_value, invoked)
    out["code"] = temp_out["code"]
    out["code2"] = temp_out["code2"]
    out["ptr"] = temp_out["ptr"]
    value["value"] = temp_value["value"]
    if out["code"] == 0:
        value["value"] += scaled_add(node["v40"])
    return out


def canonical_walk(chain, node_id, out, value, invoked):
    """Mirror 0x5d4b100. The caller already found node_id's
    slot 24 canonical, so advance past it first, compare
    eight more levels, and call the ninth level's slot
    unconditionally (recursing when that slot is canonical
    too)."""
    _exact_dict(chain, "chain")
    _exact_int(node_id, "node_id", 1 << 512, -(1 << 512))
    _exact_dict(out, "out")
    _exact_dict(value, "value")
    _exact_list(invoked, "invoked")
    invoked.append(("canonical", node_id))
    node = chain[node_id]
    nxt = node["next"]
    if nxt is None:
        raise ValueError("canonical walked past the chain end")
    current = nxt
    for _ in range(8):
        slot = chain[current]["slot24"]
        if slot is not None:
            return call_slot24(chain, current, out, value, invoked)
        nxt = chain[current]["next"]
        if nxt is None:
            raise ValueError("canonical walked past the chain end")
        current = nxt
    return call_slot24(chain, current, out, value, invoked)


def call_slot24(chain, node_id, out, value, invoked):
    """Invoke one node's slot 24. None is the canonical."""
    _exact_dict(chain, "chain")
    _exact_int(node_id, "node_id", 1 << 512, -(1 << 512))
    _exact_dict(out, "out")
    _exact_dict(value, "value")
    _exact_list(invoked, "invoked")
    slot = chain[node_id]["slot24"]
    if slot is None:
        return canonical_walk(chain, node_id, out, value, invoked)
    return slot(chain, node_id, out, value, invoked)


def walk_dispatch(chain, head, site, out=None, value=None):
    """Mirror one lea site's unrolled walk. `site` is one of
    A/B/C/D. Compares `compared` levels against the
    canonical; the first mismatch has its own slot 24
    called; all matching advances one more node and calls
    ITS slot 24. Returns (how, node_id, invoked) where how
    is 'mismatch' or 'terminal'."""
    _exact_dict(chain, "chain")
    _exact_int(head, "head", 1 << 512, -(1 << 512))
    _exact_str(site, "site")
    if out is not None:
        _exact_dict(out, "out")
    if value is not None:
        _exact_dict(value, "value")
    _exact_tables()
    compared, _terminal = SITE_DEPTHS[site]
    if out is None:
        out = fresh_out()
    if value is None:
        value = fresh_value()
    invoked = []
    current = head
    for _ in range(compared):
        if current is None:
            raise ValueError("walk ran past the chain end")
        if chain[current]["slot24"] is not None:
            call_slot24(chain, current, out, value, invoked)
            return ("mismatch", current, invoked, out, value)
        current = chain[current]["next"]
    if current is None:
        raise ValueError("walk ran past the chain end")
    call_slot24(chain, current, out, value, invoked)
    return ("terminal", current, invoked, out, value)


def site_a_sum(records):
    """Mirror site A's pre-walk SIMD sum: the +0x10 field of
    each record a pointer range points at. `records` is the
    list of +0x10 values in range order; an empty range sums
    to 0 (the binary jumps past the loop with rbx 0)."""
    if type(records) not in (list, tuple):
        raise ValueError("records must be an exact list or tuple")
    _exact_tables()
    total = 0
    for v in records:
        total = (total + v) & 0xFFFFFFFFFFFFFFFF
    return total


def site_b_gate(obj):
    """Mirror site B's entry gate: *(obj+0x270) byte 0,
    *(obj+0x271) byte 3, *(obj+0x438) nonzero, the
    (+0x1068 - +0x1060) span above 0x38, *(obj+0x10e0)
    byte 0. Any failure returns without walking."""
    _exact_dict(obj, "obj")
    return (obj["b270"] == 0 and obj["b271"] == 3
            and obj["x438"] != 0
            and (obj["x1068"] - obj["x1060"]) > 0x38
            and obj["b10e0"] == 0)


def site_c_prologue(owner):
    """Mirror site C's prologue: *(owner+0xc88) is zeroed
    when set; *(owner+0xd20) is synced to *(owner+0xd18)
    when they differ."""
    _exact_dict(owner, "owner")
    if owner["c88"] != 0:
        owner["c88"] = 0
    if owner["d18"] != owner["d20"]:
        owner["d20"] = owner["d18"]
    return owner


def site_d_config():
    """Mirror site D's stack config built before the walk:
    1 at -0x68, 0 at -0x60/-0x58, 1.0f (0x3f800000) at
    -0x50, 0 at -0x48/-0x40."""
    return {"neg68": 1, "neg60": 0, "neg58": 0,
            "neg50": 0x3F800000, "neg48": 0, "neg40": 0}


def site_a_first_use(bool_out, ptr_out, owner):
    """First use of the dispatch result in site A: bool
    nonzero goes to 0x5dca750; otherwise the pointer is
    stored and *(owner+0x38) nonzero goes to 0x5dca6f8."""
    _exact_int(bool_out, "bool_out", 1 << 512, -(1 << 512))
    _exact_int(ptr_out, "ptr_out", 1 << 512, -(1 << 512))
    _exact_dict(owner, "owner")
    if bool_out != 0:
        return "alt-0x5dca750"
    if owner["x38"] != 0:
        return "alt-0x5dca6f8"
    return ("continue", ptr_out)


def site_b_first_use(bool_out, ptr_out, limit438):
    """First use in site B: bool nonzero, or the pointer
    below *(obj+0x438), goes to 0x5e19038; otherwise the
    pointer is reduced by limit/2."""
    _exact_int(bool_out, "bool_out", 1 << 512, -(1 << 512))
    _exact_int(ptr_out, "ptr_out", 1 << 512, -(1 << 512))
    _exact_int(limit438, "limit438", 1 << 512, -(1 << 512))
    if bool_out != 0 or ptr_out < limit438:
        return "alt-0x5e19038"
    return ("continue", ptr_out - (limit438 >> 1))


def site_c_first_use(bool_out, ptr_out, arg3):
    """First use in site C: bool nonzero, or the pointer
    below arg3, goes to 0x5f7daec; otherwise the pointer
    is reduced by arg3."""
    _exact_int(bool_out, "bool_out", 1 << 512, -(1 << 512))
    _exact_int(ptr_out, "ptr_out", 1 << 512, -(1 << 512))
    _exact_int(arg3, "arg3", 1 << 512, -(1 << 512))
    if bool_out != 0 or ptr_out < arg3:
        return "alt-0x5f7daec"
    return ("continue", ptr_out - arg3)


def site_d_first_use(bool_out, ptr_out):
    """First use in site D: bool nonzero goes to
    0x5f86fcc; otherwise the pointer is stored and the
    pair iteration begins."""
    _exact_int(bool_out, "bool_out", 1 << 512, -(1 << 512))
    _exact_int(ptr_out, "ptr_out", 1 << 512, -(1 << 512))
    if bool_out != 0:
        return "alt-0x5f86fcc"
    return ("continue", ptr_out)


def install_wrapper_vtable(obj):
    """Mirror the five vtable installers (0x5fd0090,
    0x6029110, 0x6029230, 0x6029500, 0x6029620): lea the
    vtable header 0x64cdd78, add 0x10, store the result as
    the object's vptr."""
    _exact_dict(obj, "obj")
    obj["vptr"] = WRAPPER_VTABLE
    return obj


def entry_install(mode, obj, src_ptr, vtable):
    """Mirror one entry thunk (0x5fcc5d0/0x5fcc600/
    0x5fcc630) for its vtable: mode 0 installs the thunk's
    vtable (0x64cd9d0, 0x64cd9e0 or 0x64cd9f0), mode 1
    stores the given pointer, any other mode leaves the
    object alone. Returns 0 in every path."""
    _exact_int(mode, "mode", 1 << 512, -(1 << 512))
    _exact_dict(obj, "obj")
    _exact_int(src_ptr, "src_ptr", 1 << 512, -(1 << 512))
    _exact_int(vtable, "vtable", 1 << 512, -(1 << 512))
    if mode == 0:
        obj["slot0"] = vtable
    elif mode == 1:
        obj["slot0"] = src_ptr
    return 0


def resolver_fast_path(owner):
    """Mirror the resolver's first read (#3322): a cb8
    other than -1 returns at once without walking."""
    _exact_dict(owner, "owner")
    return owner["cb8"] != 0xFFFFFFFFFFFFFFFF
