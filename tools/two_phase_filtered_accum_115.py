"""Node #115 two-phase filtered accumulation (0x5f77330) with its
accumulator leaf (0x5f6b590).

RE-001 work item. This is a complete behavior, not a lone-window
fragment: the 593-byte scan takes the group's element table, filters
every element through a predicate oracle, accumulates every match
into a counter block through the 136-byte leaf, and — after a
20-hit cap on non-sentinel virtual-chain results or a full forward
scan — runs a reverse scan that stops as soon as the accumulated
+0x98 counter becomes nonzero.

Native layout (all offsets from the disassembly of
work/hl-node-115.bin, bound to provenance/artifacts.json digest
a6e2897c...5301):

  scan(groups, predicate, virtual_chain):
    count = signed32(obj + 0x50); groups are the first count
    24-byte entries at obj + 0xad8, each entry holding an 8-byte
    element-pointer array in its first two qwords (begin, end).
    count <= 0 returns at once with no predicate call.
    Phase 1 (forward): for each group in order, for each element
    pointer in [begin, end) in order:
      if not predicate(obj, element): continue
      accumulate(obj + 0x40, element)
      v = virtual_chain(obj)          (oracle; see below)
      if v == 0x400000: continue       (sentinel: not special)
      special += 1
      if special == 20: break out of both loops into phase 2
    Phase 2 (reverse): entered after phase 1 however it ended.
      if acc.f98 != 0: return at once (phase 2 skipped)
      for each group from last to first, for each element pointer
      from last to first:
        if predicate(obj, element): accumulate(obj + 0x40, element)
        if acc.f98 != 0: return at once (phase 2 ends entirely)
      (an empty group contributes nothing and is skipped)
    Return nothing (void).

  accumulate(base, element)  -- the leaf 0x5f6b590, all wrapping
  64-bit arithmetic, no calls, no return value:
    base + 0xf88 += element + 0x10
    base + 0xf90 += element + 0x90
    base + 0xf98 += element + 0x98
    base + 0xfa0 = base + 0xfa0 + element + 0x80 - element + 0x88
    base + 0xfa8 += element + 0x88
    base + 0xfb0 = base + 0xfb0 + element + 0x80 - element + 0x88
    base + 0xfc0 += 1
    base + 0xfb8 += element + 0x88
  In caller terms the base is obj + 0x40, so the counters land at
  obj + 0xfc8, +0xfd0, +0xfd8, +0xfe0, +0xfe8, +0xff0, +0xff8 and
  +0x1000; the phase-2 gate reads obj + 0xfd8, which is exactly
  base + 0xf98.

  virtual_chain(obj) -- oracle. The native code walks a link chain
  from obj + 0x1020, compares +0x70 tags along it against a global
  tag, and calls a virtual method on the first node whose tag
  differs (or on the chain head when all tags match); the returned
  qword is compared against the sentinel 0x400000. The chain walk
  and the virtual method are NOT modelled: only the sentinel
  comparison and the 20-hit cap are pinned. The predicate
  0x5f77190 is likewise an oracle returning nonzero for a match.

Assumptions recorded explicitly:
  * The group table and the count do not change while the scan
    runs; an oracle that mutated them would break the native loop
    bounds in ways the model does not reproduce.
  * Element dictionaries must carry the five fields the leaf reads
    (+0x10, +0x80, +0x88, +0x90, +0x98); a missing field raises
    ValueError instead of faulting, which is model-only.
  * A group whose byte span is not a multiple of 8, or whose end
    precedes its begin, is out of contract; the model takes the
    element list as given, so it treats any list (including an
    empty one) as the group's elements.
"""

MASK64 = (1 << 64) - 1
SENTINEL = 0x400000
SPECIAL_CAP = 20

# Element fields the accumulator leaf reads, by native offset.
LEAF_FIELDS = ("f10", "f80", "f88", "f90", "f98")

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
    _exact_tuple(LEAF_FIELDS, "leaf fields")
    _exact_pinned(LEAF_FIELDS, "leaf fields")
    _exact_int(MASK64, "mask64", 1 << 512, -(1 << 512))
    _exact_int(SENTINEL, "sentinel", 1 << 512, -(1 << 512))
    _exact_int(SPECIAL_CAP, "special cap", 1 << 512, -(1 << 512))

def _exact(value, name):
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    _exact_str(name, "name")
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value



def u64(value):
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    return _exact(value, "qword field") & MASK64


def new_acc():
    """A fresh accumulator block, keyed by leaf-relative offset."""
    _exact_tables()
    return {"f88": 0, "f90": 0, "f98": 0, "fa0": 0,
            "fa8": 0, "fb0": 0, "fb8": 0, "fc0": 0}


def accumulate(acc, elt):
    """The leaf 0x5f6b590, exactly as the native code applies it."""
    _exact_dict(acc, "acc")
    _exact_dict(elt, "elt")
    for field in LEAF_FIELDS:
        if field not in elt:
            raise ValueError("element is missing field %s" % field)
    # Validate every leaf field and accumulator qword before any
    # counter write, so a refusal leaves the block untouched.
    vals = {f: u64(elt[f]) for f in LEAF_FIELDS}
    cur = {k: u64(acc[k]) for k in
           ("f88", "f90", "f98", "fa0", "fa8", "fb0", "fb8", "fc0")}
    acc["f88"] = u64(cur["f88"] + vals["f10"])
    acc["f90"] = u64(cur["f90"] + vals["f90"])
    acc["f98"] = u64(cur["f98"] + vals["f98"])
    acc["fa0"] = u64(cur["fa0"] + vals["f80"] - vals["f88"])
    acc["fa8"] = u64(cur["fa8"] + vals["f88"])
    acc["fb0"] = u64(cur["fb0"] + vals["f80"] - vals["f88"])
    acc["fc0"] = u64(cur["fc0"] + 1)
    acc["fb8"] = u64(cur["fb8"] + vals["f88"])
    return acc


def scan(groups, predicate, virtual_chain, acc=None):
    """The scan 0x5f77330 end to end.

    groups: a list of groups, each a list of element dicts, in
    native order; len(groups) is the signed count at obj + 0x50.
    predicate: callable(element) -> truthy for a match.
    virtual_chain: callable() -> int, the oracle qword.
    Returns a dict with the accumulator block, the number of
    non-sentinel virtual results, how phase 2 ended, and a call
    log (predicate outcomes in order, virtual results in order,
    accumulated elements in order).
    """
    if type(groups) not in (list, tuple):
        raise ValueError("groups must be an exact list or tuple")
    _exact_callable(predicate, "predicate")
    _exact_callable(virtual_chain, "virtual_chain")
    if acc is not None:
        _exact_dict(acc, "acc")
    _exact_tables()
    if acc is None:
        acc = new_acc()
    log = {"predicate": [], "virtual": [], "accumulate": []}
    count = len(groups)
    if count <= 0:
        return {"acc": acc, "special": 0, "phase2": "not-run",
                "log": log}
    special = 0
    capped = False
    for group in groups:
        for elt in group:
            matched = bool(predicate(elt))
            log["predicate"].append(matched)
            if not matched:
                continue
            accumulate(acc, elt)
            log["accumulate"].append(elt)
            value = u64(virtual_chain())
            log["virtual"].append(value)
            if value == SENTINEL:
                continue
            special += 1
            if special >= SPECIAL_CAP:
                capped = True
                break
        if capped:
            break
    if u64(acc["f98"]) != 0:
        return {"acc": acc, "special": special,
                "phase2": "skipped-f98-nonzero", "log": log}
    for group in reversed(groups):
        for elt in reversed(group):
            matched = bool(predicate(elt))
            log["predicate"].append(matched)
            if matched:
                accumulate(acc, elt)
                log["accumulate"].append(elt)
            if u64(acc["f98"]) != 0:
                return {"acc": acc, "special": special,
                        "phase2": "stopped-at-nonzero-f98",
                        "log": log}
    return {"acc": acc, "special": special, "phase2": "complete",
            "log": log}
