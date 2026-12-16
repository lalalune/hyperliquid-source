"""Python model of node #115's insert helper 0x5f90bb0.

Implements the semantics pinned by
research/work-items/RE-001-insert-helper-5f90bb0-115. The window is
the inlined-insert body of a libstdc++ ``_Hashtable<u64, u64,
Identity, equal_to<u64>, hash<u64>, _Mod_range_hashing,
_Default_ranged_hash, _Prime_rehash_policy, _Hashtable_traits<false,
true, true>>`` (vendor window node115-vendor-5f90bb0; the twin copy
at 0x5da0640 differs only inside relative branch displacement
fields). It takes the table in rdi and a pointer to the key in rsi
(the consumer passes a holder whose first qword is the key) and
returns the node pointer in rax with a flag in dl: 1 when the key
was inserted by this call, 0 when it was already present. The hash
is the identity: the bucket of a key is ``key % bucket_count``
(unsigned divide). Both observed consumers (0x5f90f9c inside walk
0x5f90da0, 0x5f91217 inside getter 0x5f91010) ignore the result.

State shape (plain dict, offsets modelled as addresses):

- ``this`` is implicit. Addresses are integers in a flat space that
  starts at the table base: the before-begin slot owner (the value
  stored in a bucket slot when the bucket's first node is the list
  head) is ``BB = 0x10`` (the address of the +0x10 field itself),
  and the inline single-bucket storage is ``SINGLE = 0x30`` (the
  address of the +0x30 field). Nodes and heap bucket arrays are
  bump-allocated from ``ALLOC_BASE = 0x10000``: 0x10 bytes per node,
  ``8 * count`` bytes per bucket array, sizes rounded up to 16,
  mirroring the harness allocator so model and emulated addresses
  agree one to one.
- ``nodes`` maps a node address to ``{"next": addr | None,
  "key": int}``, mirroring the 16-byte node (next at +0x0, key at
  +0x8).
- ``buckets`` is the list of slot values for the current bucket
  array; a slot is None, ``BB``, or a node address (the node whose
  ``next`` is the bucket's first node). ``buckets_ptr`` is ``SINGLE``
  or the array's allocation address.
- ``bucket_count``, ``element_count``, ``next_resize`` are ints;
  ``max_load_factor`` is the float stored at +0x20 (the model keeps
  the Python float; callers pass values exactly representable in
  binary32).
- ``head`` mirrors the qword at +0x10 (before-begin's next).

The rehash-policy callee ``_M_need_rehash`` (PLT 0x63f0ef0) is an
external libstdc++ function, not a body in this binary; the model
implements the algorithm as executed by the runtime library
(probed against the host ``libstdc++.so.6`` symbol of the same
mangled name over the full test grid): with ``total = element_count
+ n_ins``, if ``total <= next_resize`` the answer is no; otherwise
``min_bkts`` is ``11.0 / max_load_factor`` when ``next_resize == 0``
and ``total <= 10``, else ``total / max_load_factor``; if
``min_bkts < bucket_count`` the answer is no and ``next_resize``
becomes the truncated double product ``bucket_count *
max_load_factor``; else the table grows to the first prime in the
policy list strictly above ``max(int(min_bkts), 2 * bucket_count)``
and ``next_resize`` becomes ``int(new_count * max_load_factor)``.
The prime list below is the policy's list, extracted from the
runtime library's ``__prime_list`` symbol.

The rehash body 0x5da04d0 is modelled on its success path only:
allocate and zero the new array (or reuse the inline slot when the
new count is 1), detach the list, then re-link each node in
original list order - after its bucket's current slot owner when
the slot is taken, otherwise as the new list head with the
previous-bucket slot fixup the body performs - free the old array
unless it was the inline slot, and adopt the new count. Its
exception path (restore ``next_resize`` from the caller's saved
copy and rethrow) and the helper's own cleanup pad are documented
in the packet README and not modelled.

Model-side notes (not binary behavior, stated explicitly): the
binary's empty-count find phase scans the whole list from the head;
on a well-formed table that state (count 0 with nodes present) does
not arise from these operations alone, but the model follows the
binary anyway. The binary's defensive re-test of the found node
pointer for null (0x5f90c34) is unreachable on a well-formed table
and is not modelled. The key is the first qword of the holder the
consumer passes, read at native width: bits above bit 63 never
participate, so a wide key inserts (or finds) its low qword.
"""

import math

MASK64 = (1 << 64) - 1
BB = 0x10
SINGLE = 0x30
ALLOC_BASE = 0x10000

# The libstdc++ _Prime_rehash_policy prime list, extracted from the
# runtime library's __prime_list symbol (see module docstring).
PRIMES = (
    2, 3, 5, 7, 11, 13,
    17, 19, 23, 29, 31, 37,
    41, 43, 47, 53, 59, 61,
    67, 71, 73, 79, 83, 89,
    97, 103, 109, 113, 127, 137,
    139, 149, 157, 167, 179, 193,
    199, 211, 227, 241, 257, 277,
    293, 313, 337, 359, 383, 409,
    439, 467, 503, 541, 577, 619,
    661, 709, 761, 823, 887, 953,
    1031, 1109, 1193, 1289, 1381, 1493,
    1613, 1741, 1879, 2029, 2179, 2357,
    2549, 2753, 2971, 3209, 3469, 3739,
    4027, 4349, 4703, 5087, 5503, 5953,
    6427, 6949, 7517, 8123, 8783, 9497,
    10273, 11113, 12011, 12983, 14033, 15173,
    16411, 17749, 19183, 20753, 22447, 24281,
    26267, 28411, 30727, 33223, 35933, 38873,
    42043, 45481, 49201, 53201, 57557, 62233,
    67307, 72817, 78779, 85229, 92203, 99733,
    107897, 116731, 126271, 136607, 147793, 159871,
    172933, 187091, 202409, 218971, 236897, 256279,
    277261, 299951, 324503, 351061, 379787, 410857,
    444487, 480881, 520241, 562841, 608903, 658753,
    712697, 771049, 834181, 902483, 976369, 1056323,
    1142821, 1236397, 1337629, 1447153, 1565659, 1693859,
    1832561, 1982627, 2144977, 2320627, 2510653, 2716249,
    2938679, 3179303, 3439651, 3721303, 4026031, 4355707,
    4712381, 5098259, 5515729, 5967347, 6456007, 6984629,
    7556579, 8175383, 8844859, 9569143, 10352717, 11200489,
    12117689, 13109983, 14183539, 15345007, 16601593, 17961079,
    19431899, 21023161, 22744717, 24607243, 26622317, 28802401,
    31160981, 33712729, 36473443, 39460231, 42691603, 46187573,
    49969847, 54061849, 58488943, 63278561, 68460391, 74066549,
    80131819, 86693767, 93793069, 101473717, 109783337, 118773397,
    128499677, 139022417, 150406843, 162723577, 176048909, 190465427,
    206062531, 222936881, 241193053, 260944219, 282312799, 305431229,
    330442829, 357502601, 386778277, 418451333, 452718089, 489790921,
    529899637, 573292817, 620239453, 671030513, 725980837, 785430967,
    849749479, 919334987, 994618837, 1076067617, 1164186217, 1259520799,
    1362662261, 1474249943, 1594975441, 1725587117, 1866894511, 2019773507,
    2185171673, 2364114217, 2557710269, 2767159799, 2993761039, 3238918481,
    3504151727, 3791104843, 4101556399, 4294967291, 6442450933, 8589934583,
    12884901857, 17179869143, 25769803693, 34359738337, 51539607367, 68719476731,
    103079215087, 137438953447, 206158430123, 274877906899, 412316860387, 549755813881,
    824633720731, 1099511627689, 1649267441579, 2199023255531, 3298534883309, 4398046511093,
    6597069766607, 8796093022151, 13194139533241, 17592186044399, 26388279066581, 35184372088777,
    52776558133177, 70368744177643, 105553116266399, 140737488355213, 211106232532861, 281474976710597,
    562949953421231, 1125899906842597, 2251799813685119, 4503599627370449, 9007199254740881, 18014398509481951,
    36028797018963913, 72057594037927931, 144115188075855859, 288230376151711717, 576460752303423433, 1152921504606846883,
    2305843009213693951, 4611686018427387847, 9223372036854775783, 18446744073709551557,
)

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
    _exact_int(ALLOC_BASE, "alloc base", 1 << 512, -(1 << 512))
    _exact_int(BB, "bb", 1 << 512, -(1 << 512))
    _exact_int(MASK64, "mask64", 1 << 512, -(1 << 512))
    _exact_tuple(PRIMES, "primes")
    _exact_pinned(PRIMES, "primes")
    _exact_int(SINGLE, "single", 1 << 512, -(1 << 512))

def _u64(value):
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    if type(value) is not int:
        raise ValueError("key must be an exact integer")
    return value & MASK64


def _exact_count(value, name):
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    _exact_str(name, "name")
    # Bucket/element counts are qwords: bool/float spellings
    # never alias, wide values wrap.
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value & MASK64


def _exact_factor(value):
    if type(value) not in (int, float):
        raise ValueError("value must be an exact number")
    # max_load_factor is a native double: bool never aliases 1.0.
    if type(value) not in (int, float):
        raise ValueError("max_load_factor must be a number")
    value = float(value)
    if not math.isfinite(value) or value <= 0:
        raise ValueError("max_load_factor must be positive and finite")
    return value


def next_prime_above(n):
    """First policy-list prime strictly greater than ``n``."""
    _exact_int(n, "n", 1 << 512, -(1 << 512))
    n = _exact_count(n, "growth target")
    for p in PRIMES:
        if p > n:
            return p
    raise ValueError("growth target %r past the modelled prime prefix" % (n,))


def need_rehash(state, n_bkt, n_elt, n_ins):
    """_Prime_rehash_policy::_M_need_rehash as executed by libstdc++.

    Mutates ``state["next_resize"]`` exactly where the library does
    and returns ``(grow, new_bucket_count)``; the count is 0 when
    ``grow`` is False.
    """
    _exact_dict(state, "state")
    _exact_int(n_bkt, "n_bkt", 1 << 512, -(1 << 512))
    _exact_int(n_elt, "n_elt", 1 << 512, -(1 << 512))
    _exact_int(n_ins, "n_ins", 1 << 512, -(1 << 512))
    # Validate every count/factor before next_resize can move.
    mlf = _exact_factor(state["max_load_factor"])
    n_bkt = _exact_count(n_bkt, "bucket count")
    n_elt = _exact_count(n_elt, "element count")
    n_ins = _exact_count(n_ins, "insert count")
    next_resize = _exact_count(state["next_resize"], "next_resize")
    total = (n_elt + n_ins) & MASK64  # size_t addition wraps
    if total <= next_resize:
        return (False, 0)
    if next_resize == 0 and total <= 10:
        min_bkts = 11.0 / mlf
    else:
        min_bkts = total / mlf
    if min_bkts < n_bkt:
        state["next_resize"] = int(n_bkt * mlf)
        return (False, 0)
    new_count = next_prime_above(max(int(min_bkts), 2 * n_bkt))
    state["next_resize"] = int(new_count * mlf)
    return (True, new_count)


def new_table(max_load_factor=1.0):
    """A default-constructed table: one inline bucket, empty list."""
    if type(max_load_factor) not in (int, float):
        raise ValueError("max_load_factor must be an exact number")
    _exact_tables()
    max_load_factor = _exact_factor(max_load_factor)
    return {
        "nodes": {},
        "buckets": [None],
        "buckets_ptr": SINGLE,
        "bucket_count": 1,
        "head": None,
        "element_count": 0,
        "max_load_factor": max_load_factor,
        "next_resize": 0,
        "alloc_next": ALLOC_BASE,
    }


def _alloc(state, size):
    _exact_dict(state, "state")
    _exact_int(size, "size", 1 << 512, -(1 << 512))
    size = _exact_count(size, "allocation size")
    addr = _exact_count(state["alloc_next"], "alloc_next")
    state["alloc_next"] = (addr + ((size + 15) & ~15)) & ((1 << 64) - 1)
    return addr


def _slot_next(state, slot):
    _exact_dict(state, "state")
    _exact_int(slot, "slot", 1 << 512, -(1 << 512))
    if slot == BB:
        return state["head"]
    return state["nodes"][slot]["next"]


def _set_slot_next(state, slot, value):
    _exact_dict(state, "state")
    _exact_int(slot, "slot", 1 << 512, -(1 << 512))
    if value is not None:
        _exact_int(value, "value", 1 << 512, -(1 << 512))
    if slot == BB:
        state["head"] = value
    else:
        state["nodes"][slot]["next"] = value


def _rehash(state, new_count, saved_state):
    """Rehash body 0x5da04d0, success path (see module docstring).

    ``saved_state`` is the caller's saved ``next_resize``; the body
    reads it only on its exception path, so it is accepted and
    unused here.
    """
    _exact_dict(state, "state")
    _exact_int(new_count, "new_count", 1 << 512, -(1 << 512))
    if new_count == 1:
        new_ptr = SINGLE
        new_buckets = [None]
    else:
        new_ptr = _alloc(state, 8 * new_count)
        new_buckets = [None] * new_count
    old_ptr = state["buckets_ptr"]
    node = state["head"]
    state["head"] = None
    prev_bkt = 0
    while node is not None:
        nxt = state["nodes"][node]["next"]
        bkt = _u64(state["nodes"][node]["key"]) % new_count
        slot = new_buckets[bkt]
        if slot is not None:
            state["nodes"][node]["next"] = _slot_next(state, slot)
            _set_slot_next(state, slot, node)
        else:
            state["nodes"][node]["next"] = state["head"]
            state["head"] = node
            new_buckets[bkt] = BB
            if state["nodes"][node]["next"] is not None:
                new_buckets[prev_bkt] = node
            prev_bkt = bkt
        node = nxt
    # Adopting the new array frees the old one unless it was inline;
    # the addresses stay allocated in the model either way.
    state["buckets"] = new_buckets
    state["buckets_ptr"] = new_ptr
    state["bucket_count"] = new_count


def insert(state, key):
    """Insert helper 0x5f90bb0: insert ``key`` if absent.

    Returns ``(node_address, inserted)`` mirroring the rax/dl pair.
    """
    _exact_dict(state, "state")
    _exact_int(key, "key", 1 << 512, -(1 << 512))
    _exact_tables()
    # Validate key and every stored field need_rehash/_alloc will
    # read into locals first, so a refused insert mutates nothing
    # (not even the spelling of element_count).
    key = _u64(key)
    element_count = _exact_count(state["element_count"],
                                 "element count")
    bucket_count = _exact_count(state["bucket_count"], "bucket count")
    if bucket_count == 0:
        raise ValueError("bucket count must be nonzero")
    _exact_factor(state["max_load_factor"])
    _exact_count(state["next_resize"], "next_resize")
    _exact_count(state["alloc_next"], "alloc_next")
    state["element_count"] = element_count
    state["bucket_count"] = bucket_count
    nodes = state["nodes"]
    if state["element_count"] != 0:
        bkt = key % state["bucket_count"]
        slot = state["buckets"][bkt]
        if slot is not None:
            node = _slot_next(state, slot)
            while True:
                if _u64(nodes[node]["key"]) == key:
                    return (node, False)
                nxt = nodes[node]["next"]
                if nxt is None:
                    break
                if _u64(nodes[nxt]["key"]) % state["bucket_count"] != bkt:
                    break
                node = nxt
    else:
        node = state["head"]
        while node is not None:
            if _u64(nodes[node]["key"]) == key:
                return (node, False)
            node = nodes[node]["next"]
        bkt = key % state["bucket_count"]
    # Insert path: allocate and populate the node first.
    new_node = _alloc(state, 0x10)
    nodes[new_node] = {"next": None, "key": key}
    saved_state = state["next_resize"]
    grow, new_count = need_rehash(
        state, state["bucket_count"], state["element_count"], 1)
    if grow:
        _rehash(state, new_count, saved_state)
        bkt = key % state["bucket_count"]
    slot = state["buckets"][bkt]
    if slot is not None:
        nodes[new_node]["next"] = _slot_next(state, slot)
        _set_slot_next(state, slot, new_node)
    else:
        old_head = state["head"]
        state["head"] = new_node
        nodes[new_node]["next"] = old_head
        if old_head is not None:
            old_bkt = _u64(nodes[old_head]["key"]) % state["bucket_count"]
            state["buckets"][old_bkt] = new_node
        state["buckets"][bkt] = BB
    state["element_count"] += 1
    return (new_node, True)
