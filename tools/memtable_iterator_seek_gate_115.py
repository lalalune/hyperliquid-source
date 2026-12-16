"""Node #115 memtable iterator seek gate (0x5f08c40) model.

Validates the #94 seek-gate mapping (RE-001, window 0x5168610) against
node #115 under RE-014: same behavior shape, #115 addresses, layouts
and constants. Every rule below is pinned to the verbatim disassembly
in research/work-items/RE-014-memtable-iterator-seek-gate-115/.

Field layout of ``this`` (rbx): probe-table object at +0x28 (or null),
prefix-chain object at +0x30, comparator holder at +0x48, inner
iterator at +0x50, ready flag at +0x58. The target is a slice pointer
(ptr at +0x0, len at +0x8) whose last 8 bytes are the trailer.
"""

KNOWN_FN = 0x5F06550
HASH_SEED = 0xBC9F1D34
MASK_CONST = 0x9E3779B97F4A7C13
MASK64 = (1 << 64) - 1
MASK32 = (1 << 32) - 1

PERF_LEVEL_GOT = 0x64ED2B0
KNOWN_FN_GOT = 0x64ED7B8
PERF_HELPER = 0x606DD10
TIMER_FACTORY = 0x5FE2680
TIMER_DESTROY = 0x5F05950
PROBE_HASH = 0x61C34A0
REFRESH = 0x5F08B00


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
    _exact_int(HASH_SEED, "hash seed", 1 << 512, -(1 << 512))
    _exact_int(KNOWN_FN, "known fn", 1 << 512, -(1 << 512))
    _exact_int(KNOWN_FN_GOT, "known fn got", 1 << 512, -(1 << 512))
    _exact_int(MASK32, "mask32", 1 << 512, -(1 << 512))
    _exact_int(MASK64, "mask64", 1 << 512, -(1 << 512))
    _exact_int(MASK_CONST, "mask const", 1 << 512, -(1 << 512))
    _exact_int(PERF_HELPER, "perf helper", 1 << 512, -(1 << 512))
    _exact_int(PERF_LEVEL_GOT, "perf level got", 1 << 512, -(1 << 512))
    _exact_int(PROBE_HASH, "probe hash", 1 << 512, -(1 << 512))
    _exact_int(REFRESH, "refresh", 1 << 512, -(1 << 512))
    _exact_int(TIMER_DESTROY, "timer destroy", 1 << 512, -(1 << 512))
    _exact_int(TIMER_FACTORY, "timer factory", 1 << 512, -(1 << 512))

def _exact(value, name):
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    _exact_str(name, "name")
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value


def probe_len(target_len, holder_plus_0x28):
    """Probe length: target_len - 8 (trailer) - holder+0x28."""
    _exact_int(target_len, "target_len", 1 << 512, -(1 << 512))
    _exact_int(holder_plus_0x28, "holder_plus_0x28", 1 << 512, -(1 << 512))
    return (_exact(target_len, "target_len") - 8
            - _exact(holder_plus_0x28, "holder+0x28"))


def chain_slice_lens(plen):
    """Four chain slices: plen, plen-8, plen-16, plen-24."""
    _exact_int(plen, "plen", 1 << 512, -(1 << 512))
    plen = _exact(plen, "plen")
    return [plen, plen - 8, plen - 16, plen - 24]


def probe_base(count, hash32):
    """Base word index: (count * hash32) >> 32.

    count is the table +0x0 dword (mov (%r12),%r8d at 0x5f08dda) and
    hash32 is zero-extended (mov %eax,%eax at 0x5f08dde) before the
    imul/shr at 0x5f08df6/0x5f08dfe, so both read at dword width.
    """
    _exact_int(count, "count", 1 << 512, -(1 << 512))
    _exact_int(hash32, "hash32", 1 << 512, -(1 << 512))
    return ((_exact(count, "count") & MASK32)
            * (_exact(hash32, "hash32") & MASK32)) >> 32


def mask_bits(h64):
    """Two-bit mask positions of a rotated hash value."""
    _exact_int(h64, "h64", 1 << 512, -(1 << 512))
    h64 = _exact(h64, "hash64") & MASK64
    return (h64 & 63, (h64 >> 6) & 63)


def ror12(h64):
    """Rotate a 64-bit value right by 12."""
    _exact_int(h64, "h64", 1 << 512, -(1 << 512))
    h64 = _exact(h64, "hash64") & MASK64
    return ((h64 >> 12) | ((h64 << 52) & MASK64)) & MASK64


def probe(words, base, rounds, hash32):
    """Probe filter. Returns True on hit, False on miss.

    Round k tests words[base XOR k] against the two mask bits of the
    current rotated hash. The hash starts as hash32 * MASK_CONST and
    rotates right 12 after each non-final round. Round 0 is always
    tested, even when rounds is 0, so max(rounds, 1) rounds run.
    """
    if type(words) not in (list, tuple, dict):
        raise ValueError("words must be an exact list, tuple or dict")
    _exact_int(base, "base", 1 << 512, -(1 << 512))
    _exact_int(rounds, "rounds", 1 << 512, -(1 << 512))
    _exact_int(hash32, "hash32", 1 << 512, -(1 << 512))
    # rounds is the table +0x4 dword, compared unsigned against the
    # dword round counter (cmp 0x4(%r12),%r10d at 0x5f08e4a).
    base = _exact(base, "base")
    rounds = _exact(rounds, "rounds") & MASK32
    h = ((_exact(hash32, "hash32") & MASK32) * MASK_CONST) & MASK64
    for k in range(max(rounds, 1)):
        b0, b1 = mask_bits(h)
        word = _exact(words[base ^ k], "probe word") & MASK64
        if not (word & (1 << b0)) or not (word & (1 << b1)):
            return False
        h = ror12(h)
    return True


def chain_gate(levels):
    """Prefix-chain gate. Returns 'probe' or 'inner'.

    ``levels`` is a list of four (virtual, predicate) pairs, where
    ``predicate`` is the bool the +0xa0 virtual would return if called
    (ignored when the level is skipped). At each of the first three
    levels, a virtual exactly equal to KNOWN_FN is skipped and the
    chain descends; any other virtual is called: False goes to the
    inner seek, True goes straight to the probe. The fourth level is
    always called with the same two outcomes.
    """
    if type(levels) not in (list, tuple):
        raise ValueError("levels must be an exact list or tuple")
    for _pair in levels:
        if type(_pair) not in (list, tuple) or len(_pair) != 2:
            raise ValueError("level must be an exact (virtual, predicate) pair")
        _exact_int(_pair[0], "virtual", 1 << 512, -(1 << 512))
        if _pair[1] is not None:
            _exact_bool(_pair[1], "predicate")
    for i, (virtual, predicate) in enumerate(levels):
        if i < 3 and virtual == KNOWN_FN:
            continue
        return "probe" if predicate else "inner"
    raise AssertionError("fourth level must call, never skip")


def seek_gate(table, holder28, target_len, levels, words, count,
              rounds, hash32, perf_byte, timer_start, timer_end,
              inner_valid):
    """Whole seek gate. Returns (outcome, ready, counters, timer_add).

    outcome is 'inner' (inner seek + valid + refresh ran) or 'miss'
    (ready False, no inner seek, no refresh). counters maps the perf
    counter offsets (+0x140 entry, +0x200 hit, +0x208 miss) to their
    increments; all are gated on perf_byte > 1. timer_add is
    timer_end - timer_start when the timer was installed
    (perf_byte > 2) and its start value is nonzero, else None; the
    timer record is destroyed on every exit path in that case.
    """
    if type(table) is bool or type(table) is float or (isinstance(table, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(table) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("table must be exact")
    _exact_int(holder28, "holder28", 1 << 512, -(1 << 512))
    _exact_int(target_len, "target_len", 1 << 512, -(1 << 512))
    if table is not None:
        if type(levels) not in (list, tuple):
            raise ValueError("levels must be an exact list or tuple")
        for _pair in levels:
            if type(_pair) not in (list, tuple) or len(_pair) != 2:
                raise ValueError("level must be an exact (virtual, predicate) pair")
            _exact_int(_pair[0], "virtual", 1 << 512, -(1 << 512))
            if _pair[1] is not None:
                _exact_bool(_pair[1], "predicate")
    if table is not None and chain_gate(levels) == "probe":
        if type(words) not in (list, tuple, dict):
            raise ValueError("words must be an exact list, tuple or dict")
    if table is not None and chain_gate(levels) == "probe":
        _exact_int(count, "count", 1 << 512, -(1 << 512))
    if table is not None and chain_gate(levels) == "probe":
        _exact_int(rounds, "rounds", 1 << 512, -(1 << 512))
    if table is not None and chain_gate(levels) == "probe":
        _exact_int(hash32, "hash32", 1 << 512, -(1 << 512))
    _exact_int(perf_byte, "perf_byte", 1 << 512, -(1 << 512))
    if type(perf_byte) is int and perf_byte & 0xFF > 2:
        _exact_int(timer_start, "timer_start", 1 << 512, -(1 << 512))
    if type(perf_byte) is int and perf_byte & 0xFF > 2 and type(timer_start) is int and timer_start != 0:
        _exact_int(timer_end, "timer_end", 1 << 512, -(1 << 512))
    _exact_bool(inner_valid, "inner_valid")
    _exact_tables()
    # The native gates are unsigned byte compares (cmpb $0x1 and
    # cmpb $0x2, ja/jbe), so only the low byte is ever read.
    perf_byte = _exact(perf_byte, "perf_byte") & 0xFF
    counters = {}
    if perf_byte > 1:
        counters[0x140] = 1
    timer_add = None
    if perf_byte > 2 and _exact(timer_start, "timer_start"):
        timer_add = (_exact(timer_end, "timer_end")
                     - _exact(timer_start, "timer_start"))

    def inner():
        return ("inner", inner_valid, counters, timer_add)

    if table is None:
        return inner()
    if chain_gate(levels) == "inner":
        return inner()
    if probe(words, probe_base(count, hash32), rounds, hash32):
        if perf_byte > 1:
            counters[0x200] = 1
        return inner()
    if perf_byte > 1:
        counters[0x208] = 1
    return ("miss", False, counters, timer_add)
