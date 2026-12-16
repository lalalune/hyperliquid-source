"""Model of node #115 routine 0x61c2cb0: the hash-long
with-seed body (inputs of 241 bytes and longer).

The routine (FDE 0x61c2cb0..0x61c3221, 1393 bytes) is the
callee the merged hash packet for the parent dispatch
(RE-001-hash-callee-61c3530-115, PR #3486) left by contract
only for lengths 241 and above: the parent restores the
argument registers and tail-jumps here from 0x61c3808, its
sole entry (no direct call site exists anywhere in the
binary). The RE-002 vendor census registers this body as
librocksdb-sys 0.11.0+8.1.1 `XXPH3_hashLong_64b_withSeed`;
that identity is cited, not re-asserted -- this model pins
the body's own instructions.

Signature: hash(data=rdi, length=rsi, seed=rdx) -> rax,
the same three arguments the parent received. The input is
read, never written; the only writes are to the routine's
own 0x118-byte stack frame (an 8-qword accumulator array at
frame +0x00..+0x40 and a 192-byte customised secret at
frame +0x40..+0x100, plus the stack-canary slot at
frame +0x108).

What the routine does, in its own instruction order:

  1. Seed delegation. If seed == 0 it checks the canary,
     restores rsp and tail-jumps to the seedless body at
     0x61c2890 (FDE 0x61c2890..0x61c2cad) with rdi/rsi/rdx
     untouched -- the arguments pass through verbatim. That
     body is by contract only here.
  2. Custom secret. For seed != 0 it builds a 192-byte
     secret on the stack from the 192-byte default secret
     held as scattered .rodata constants: even qwords get
     +seed, odd qwords get -seed (mod 2^64). The exact
     wiring -- which .rodata qword feeds each secret qword,
     and with which sign -- is pinned in SECRET_SOURCES
     below; the compiler deinterleaved the default secret
     into an even-qword vector set and an odd-qword vector
     set and interleaved the two adjusted halves back with
     punpcklqdq/punpckhqdq, which is why the sources are not
     address-ordered.
  3. Accumulator init. Eight qwords, loaded from four
     .rodata chunks (0x455960, 0x455950, 0x453a30,
     0x4525e0) and also stored to frame +0x00..+0x40:
     ACC_INIT below.
  4. Block loop. nb_blocks = length >> 10. Each
     1024-byte block runs 16 stripes of 64 bytes (stripe s
     reads its secret at byte offset 8*s of the custom
     secret), then one scramble of the accumulators
     against the custom secret's last 64 bytes.
  5. Remaining stripes. nb = (length >> 6) & 0xf stripes
     are accumulated from data + (length & ~1023), at the
     same secret offsets 8*s.
  6. Last stripe. If length & 63 != 0, one final stripe is
     accumulated from the input's last 64 bytes
     (data + length - 64) against the custom secret at
     byte offset 121 (= 192 - 64 - 7). That offset is not
     qword-aligned: the body loads the secret bytes with
     movdqu directly (at frame +0xb9, +0xc9, +0xd9, +0xe9),
     so the key words straddle the secret's qwords.
  7. Merge hand-off. The routine calls the merge callee
     0x61c27f0 (FDE 0x61c27f0..0x61c2888) once, with
     rdi = the accumulator array (frame +0x00),
     rsi = the custom secret + 11 bytes, and
     rdx = length * 0x9e3779b185ebca87 (mod 2^64), and
     returns its rax after re-checking the canary. That
     body is by contract only here; the model answers the
     call with merge_accs() below, the standard fold-and-
     avalanche contract, and the packet claims only the
     hand-off (arguments, order, return flow), not the
     callee's internals.

The accumulate step (identical instruction pattern in the
block loop, the remaining-stripes loop and the last
stripe), per 16-byte lane pair j = 0..3 of a stripe, with
secret byte offset o = stripe_offset + 16*j:

    key_lo = data64[2*j]   XOR secret64[o]
    key_hi = data64[2*j+1] XOR secret64[o + 8]
    acc[2*j]   += data64[2*j]   + lo32(key_lo) * hi32(key_lo)
    acc[2*j+1] += data64[2*j+1] + lo32(key_hi) * hi32(key_hi)

all mod 2^64. The scramble step, per lane pair j:

    x = acc[i] XOR secret64[128 + 8*i] XOR (acc[i] >> 47)
    acc[i] = x * 0x9e3779b1            (mod 2^64)

for i = 0..7, using the custom secret's bytes 128..192.

Callee contracts (bodies not claimed by this packet):
  * delegate(data, length): the seedless body at
    0x61c2890, entered by tail jump with the arguments
    unchanged (rdx is still 0); its rax is this routine's
    return value on the seed == 0 path.
  * merge(acc, secret, start): the merge callee at
    0x61c27f0, called once with the accumulator tuple, the
    192-byte custom secret (of which it is handed the
    pointer at byte offset 11) and
    start = length * PRIME64_1; its rax is this routine's
    return value on every seed != 0 path.

Memory interface: `mem` is a bytearray addressed by
absolute address minus MEM_BASE (MEM_BASE = 0 in the
model's own coordinate system; callers translate). The two
callees are supplied as one `env` object with
delegate/merge callables, so the tests and the
differential answer them with recording stubs.
"""

MASK64 = 0xFFFFFFFFFFFFFFFF
PRIME32_1 = 0x9E3779B1
PRIME64_1 = 0x9E3779B185EBCA87

ROUTINE = 0x61C2CB0
DELEGATE = 0x61C2890
MERGE = 0x61C27F0

# The 192-byte default secret, as 24 qwords in secret
# order, read out of the binary's .rodata at the source
# addresses in SECRET_SOURCES.
DEFAULT_SECRET = [
    0xBE4BA423396CFEB8, 0x1CAD21F72C81017C,
    0xDB979083E96DD4DE, 0x1F67B3B7A4A44072,
    0x78E5C0CC4EE679CB, 0x2172FFCC7DD05A82,
    0x8E2443F7744608B8, 0x4C263A81E69035E0,
    0xCB00C391BB52283C, 0xA32E531B8B65D088,
    0x4EF90DA297486471, 0xD8ACDEA946EF1938,
    0x3F349CE33F76FAA8, 0x1D4F0BC7C7BBDCF9,
    0x3159B4CD4BE0518A, 0x647378D9C97E9FC8,
    0xC3EBD33483ACC5EA, 0xEB6313FAFFA081C5,
    0x49DAF0B751DD0D17, 0x9E68D429265516D3,
    0xFCA1477D58BE162B, 0xCE31D07AD1B8F88F,
    0x280416958F3ACB45, 0x7E404BBBCAFBD7AF,
]

# (source .rodata address, sign) for each custom-secret
# qword: the qword stored at secret byte offset 8*i is
# read64(source) + sign * seed (mod 2^64). Even qwords
# take +seed from one deinterleaved constant set, odd
# qwords take -seed from the other.
SECRET_SOURCES = [
    (0x455F90, +1), (0x455CF0, -1),
    (0x455F98, +1), (0x455CF8, -1),
    (0x454BC0, +1), (0x4532E0, -1),
    (0x454BC8, +1), (0x4532E8, -1),
    (0x452290, +1), (0x4562E0, -1),
    (0x452298, +1), (0x4562E8, -1),
    (0x455980, +1), (0x4522A0, -1),
    (0x455988, +1), (0x4522A8, -1),
    (0x4548E0, +1), (0x453ED0, -1),
    (0x4548E8, +1), (0x453ED8, -1),
    (0x4514C0, +1), (0x450E30, -1),
    (0x4514C8, +1), (0x450E38, -1),
]

ACC_INIT = [
    0x00000000C2B2AE3D, 0x9E3779B185EBCA87,
    0xC2B2AE3D27D4EB4F, 0x165667B19E3779F9,
    0x85EBCA77C2B2AE63, 0x0000000085EBCA77,
    0x27D4EB2F165667C5, 0x000000009E3779B1,
]
ACC_INIT_SOURCES = [0x455960, 0x455968, 0x455950, 0x455958,
                    0x453A30, 0x453A38, 0x4525E0, 0x4525E8]

MERGE_SECRET_OFFSET = 11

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
    _exact_list(ACC_INIT, "acc init")
    _exact_pinned(ACC_INIT, "acc init")
    _exact_list(ACC_INIT_SOURCES, "acc init sources")
    _exact_pinned(ACC_INIT_SOURCES, "acc init sources")
    _exact_list(DEFAULT_SECRET, "default secret")
    _exact_pinned(DEFAULT_SECRET, "default secret")
    _exact_int(DELEGATE, "delegate", 1 << 512, -(1 << 512))
    _exact_int(LAST_STRIPE_SECRET_OFFSET, "last stripe secret offset", 1 << 512, -(1 << 512))
    _exact_int(MASK64, "mask64", 1 << 512, -(1 << 512))
    _exact_int(MERGE, "merge", 1 << 512, -(1 << 512))
    _exact_int(MERGE_SECRET_OFFSET, "merge secret offset", 1 << 512, -(1 << 512))
    _exact_int(PRIME32_1, "prime32 1", 1 << 512, -(1 << 512))
    _exact_int(PRIME64_1, "prime64 1", 1 << 512, -(1 << 512))
    _exact_int(ROUTINE, "routine", 1 << 512, -(1 << 512))
    _exact_int(SCRAMBLE_SECRET_OFFSET, "scramble secret offset", 1 << 512, -(1 << 512))
    _exact_list(SECRET_SOURCES, "secret sources")
    _exact_pinned(SECRET_SOURCES, "secret sources")

def _exact(value, name, mask=(1 << 64) - 1):
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    _exact_str(name, "name")
    _exact_int(mask, "mask", 1 << 512, -(1 << 512))
    # A native field read exactly: bool/float spellings never
    # alias, wide values wrap to the field width.
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value & mask


def _bytes_like(value, name):
    if type(value) not in (bytes, bytearray, memoryview):
        raise ValueError("value must be an exact byte buffer")
    _exact_str(name, "name")
    if isinstance(value, (bytes, bytearray)):
        return value
    if isinstance(value, memoryview):
        try:
            return value.cast("B")
        except (TypeError, ValueError):
            raise ValueError("%s must be a contiguous byte buffer" % name)
    raise ValueError("%s must be a bytes-like buffer" % name)


def _acc_words(acc):
    if type(acc) not in (list, tuple):
        raise ValueError("acc must be an exact list or tuple")
    words = [_exact(w, "accumulator") for w in acc]
    if len(words) != 8:
        raise ValueError("accumulator must hold 8 qwords")
    return words


def _secret_words(secret):
    if type(secret) not in (list, tuple):
        raise ValueError("secret must be an exact list or tuple")
    words = [_exact(w, "secret qword") for w in secret]
    if len(words) != 24:
        raise ValueError("secret must hold 24 qwords")
    return words

LAST_STRIPE_SECRET_OFFSET = 121
SCRAMBLE_SECRET_OFFSET = 128


def _rd64(mem, addr):
    if type(mem) not in (bytes, bytearray, memoryview):
        raise ValueError("mem must be an exact bytes-like buffer")
    _exact_int(addr, "addr", 1 << 512, -(1 << 512))
    mem = _bytes_like(mem, "memory")
    addr = _exact(addr, "address")
    if addr + 8 > len(mem):
        raise ValueError("qword read out of range")
    return int.from_bytes(mem[addr:addr + 8], "little")


def custom_secret(seed):
    """The 192-byte stack secret for a nonzero seed, as a
    list of 24 qwords: even qwords are the default secret
    plus the seed, odd qwords are the default secret minus
    the seed (all mod 2^64)."""
    _exact_int(seed, "seed", 1 << 512, -(1 << 512))
    _exact_tables()
    seed = _exact(seed, "seed")
    out = []
    for i, word in enumerate(DEFAULT_SECRET):
        if i % 2 == 0:
            out.append((word + seed) & MASK64)
        else:
            out.append((word - seed) & MASK64)
    return out


def secret_bytes(secret):
    """Serialise a 24-qword secret to its 192 bytes."""
    if type(secret) not in (list, tuple):
        raise ValueError("secret must be an exact list or tuple")
    return b"".join(word.to_bytes(8, "little")
                    for word in _secret_words(secret))


def _secret64(secret, byte_offset):
    """Read one secret qword at an arbitrary byte offset.
    The stripe offsets in the block and remaining-stripes
    loops are multiples of 8, but the last stripe reads at
    byte offset 121, which is not qword-aligned: the body
    loads those secret bytes with movdqu straight from the
    stack secret, so the model reads bytes too."""
    if type(secret) not in (list, tuple):
        raise ValueError("secret must be an exact list or tuple")
    _exact_int(byte_offset, "byte_offset", 1 << 512, -(1 << 512))
    if type(byte_offset) is not int or byte_offset < 0:
        raise ValueError("secret offset must be an exact offset")
    raw = secret_bytes(secret)
    if byte_offset + 8 > len(raw):
        raise ValueError("secret read out of range")
    return int.from_bytes(raw[byte_offset:byte_offset + 8], "little")


def accumulate_512(acc, mem, data_addr, secret, secret_byte_offset):
    """One 64-byte stripe: the accumulate step quoted in
    the module docstring, applied in place to the 8-qword
    accumulator list `acc`."""
    if type(acc) not in (list, tuple):
        raise ValueError("acc must be an exact list or tuple")
    if type(mem) not in (bytes, bytearray, memoryview):
        raise ValueError("mem must be an exact bytes-like buffer")
    _exact_int(data_addr, "data_addr", 1 << 512, -(1 << 512))
    if type(secret) not in (list, tuple):
        raise ValueError("secret must be an exact list or tuple")
    _exact_int(secret_byte_offset, "secret_byte_offset", 1 << 512, -(1 << 512))
    # Validate acc/secret/address and every stripe bound before
    # mutating acc in place: the secret window (offset + 64 of
    # the 192-byte secret) and the 64-byte data stripe in mem.
    if type(acc) is not list:
        raise ValueError("accumulator must be a mutable list")
    words = _acc_words(acc)
    _secret_words(secret)
    data_addr = _exact(data_addr, "data address")
    if type(secret_byte_offset) is not int or secret_byte_offset < 0 \
            or secret_byte_offset + 64 > 192:
        raise ValueError("secret offset must be an exact offset "
                         "with its 64-byte window in the secret")
    mem = _bytes_like(mem, "memory")
    if data_addr + 64 > len(mem):
        raise ValueError("data stripe out of range")
    for i in range(8):
        acc[i] = words[i]
    for j in range(4):
        o = secret_byte_offset + 16 * j
        for k in range(2):
            i = 2 * j + k
            data_word = _rd64(mem, data_addr + 8 * i)
            key = data_word ^ _secret64(secret, o + 8 * k)
            prod = (key & 0xFFFFFFFF) * (key >> 32)
            acc[i] = (acc[i] + data_word + prod) & MASK64


def scramble_acc(acc, secret):
    """The per-block scramble: xor each accumulator with
    the custom secret's last 64 bytes and with its own
    value shifted right by 47, then multiply by
    PRIME32_1 (mod 2^64)."""
    if type(acc) not in (list, tuple):
        raise ValueError("acc must be an exact list or tuple")
    if type(secret) not in (list, tuple):
        raise ValueError("secret must be an exact list or tuple")
    if type(acc) is not list:
        raise ValueError("accumulator must be a mutable list")
    words = _acc_words(acc)
    _secret_words(secret)
    for i in range(8):
        acc[i] = words[i]
    for i in range(8):
        x = acc[i] ^ _secret64(secret, SCRAMBLE_SECRET_OFFSET + 8 * i)
        x ^= acc[i] >> 47
        acc[i] = (x * PRIME32_1) & MASK64


def _fold64(a, b):
    _exact_int(a, "a", 1 << 512, -(1 << 512))
    _exact_int(b, "b", 1 << 512, -(1 << 512))
    product = _exact(a, "fold operand") * _exact(b, "fold operand")
    return ((product & MASK64) ^ (product >> 64)) & MASK64


def merge_accs(acc, secret_window, start):
    """The merge contract the model answers the 0x61c27f0
    call with: fold the eight accumulators against the 64
    secret bytes starting at the handed pointer (custom
    secret + 11), sum onto `start`, and avalanche. This is
    the contract function shared with the differential; the
    callee's own body is not claimed by the packet."""
    if type(acc) not in (list, tuple):
        raise ValueError("acc must be an exact list or tuple")
    if type(secret_window) not in (bytes, bytearray, memoryview):
        raise ValueError("secret_window must be an exact bytes-like buffer")
    _exact_int(start, "start", 1 << 512, -(1 << 512))
    acc = _acc_words(acc)
    secret_window = _bytes_like(secret_window, "secret window")
    if len(secret_window) != 64:
        raise ValueError("secret window must hold exactly 64 bytes")
    result = _exact(start, "start")
    for i in range(4):
        lo = int.from_bytes(secret_window[16 * i:16 * i + 8], "little")
        hi = int.from_bytes(secret_window[16 * i + 8:16 * i + 16],
                            "little")
        result = (result + _fold64(acc[2 * i] ^ lo,
                                   acc[2 * i + 1] ^ hi)) & MASK64
    result ^= result >> 37
    result = (result * 0x165667B19E3779F9) & MASK64
    result ^= result >> 32
    return result


def hash_long_seed(mem, data, length, seed, env):
    """Run the hash-long with-seed body 0x61c2cb0 against
    the model memory.

    `data` is the input address and `length` its byte
    length (the parent's contract reaches this body only
    for length >= 241, but the body itself imposes no
    check). For seed == 0 the body delegates:
    env.delegate(data, length) is entered with the
    arguments unchanged and its return value is returned.
    For seed != 0 the body accumulates as documented and
    finishes through env.merge(acc, secret, start), with
    acc the final accumulator tuple, secret the 192-byte
    custom secret and start = length * PRIME64_1 mod 2^64;
    its return value is returned.
    """
    if type(mem) not in (bytes, bytearray, memoryview):
        raise ValueError("mem must be an exact bytes-like buffer")
    _exact_int(data, "data", 1 << 512, -(1 << 512))
    _exact_int(length, "length", 1 << 512, -(1 << 512))
    _exact_int(seed, "seed", 1 << 512, -(1 << 512))
    _exact_obj(env, "env")
    _exact_tables()
    seed = _exact(seed, "seed")
    data = _exact(data, "data address")
    # length is a size_t: a negative spelling wraps to the qword
    # length, and the delegate arm sees that wrapped length
    # unchanged (the contract boundary is the qword value).
    length = _exact(length, "length")
    if seed == 0:
        return env.delegate(data, length)
    # The accumulate arm reads [data, data+length); refuse a
    # stripe range outside mem before any block runs (a wrapped
    # negative length refuses here instead of looping).
    mem = _bytes_like(mem, "memory")
    if length and data + length > len(mem):
        raise ValueError("input range out of range")
    secret = custom_secret(seed)
    acc = list(ACC_INIT)
    nb_blocks = length >> 10
    for block in range(nb_blocks):
        base = data + block * 1024
        for stripe in range(16):
            accumulate_512(acc, mem, base + 64 * stripe,
                           secret, 8 * stripe)
        scramble_acc(acc, secret)
    remaining = (length >> 6) & 0xF
    rest = data + (length & 0xFFFFFFFFFFFFFC00)
    for stripe in range(remaining):
        accumulate_512(acc, mem, rest + 64 * stripe,
                       secret, 8 * stripe)
    if length & 63:
        accumulate_512(acc, mem, data + length - 64,
                       secret, LAST_STRIPE_SECRET_OFFSET)
    start = (length * PRIME64_1) & MASK64
    return env.merge(tuple(acc), secret_bytes(secret), start)
