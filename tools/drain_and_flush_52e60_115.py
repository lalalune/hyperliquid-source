"""Python model of node #115 routine 0x5d52e60 (RE-001 drain-and-flush).

The routine takes a holder pointer in rdi. It drains two pending lists,
then repeatedly removes the head record of a hash-linked record set,
emitting one callback per record, until the record count reaches zero,
and finishes with a tail counter decrement, a subobject call and a
tail jump. Callee implementations are call-shape only here: the list
element destructors (0x5f04800, 0x5d8d820), the range builders
(0x5d4a6a0), the guard pair (0x606ca40, 0x60d52f0), the tail subobject
call (0x60d57c0) and the per-record callback (0x5e4b7c0) enter the
model as operations, not as computed results.

Holder fields (offsets pinned, kinds not pinned):
  +0x700  subobject passed to the guard pair
  +0xa10  object passed to the tail subobject call
  +0x1318 record-table base, +0x1320 table modulus, +0x1328 record head,
          +0x1330 record count (qword), +0x1444 tail counter (dword)
  +0x1398/+0x13a0/+0x13a8/+0x13b0/+0x13b8  list A cursor/pair/base/chain/end
  +0x13e8/+0x13f0/+0x13f8/+0x1400/+0x1408  list B cursor/pair/base/chain/end

Record fields: +0x00 next pointer, +0x08 bucket key, +0x10 string A
(ptr/size/capacity at +0x10/+0x18/+0x20), +0x30 string B (at
+0x30/+0x38/+0x40), +0x50 dword callback argument, +0x58 qword callback
argument, +0x60 dword callback argument; records are freed with size
0x68. A string is in short form when its data pointer equals its own
base + 0x10, in which case disposal frees nothing; otherwise disposal
is a sized delete of (pointer, capacity + 1).

Lists are modelled as a sequence of chunks; each chunk is a list of
elements (None for a null slot). Popping the last element of a chunk
frees that chunk's 0x200 buffer (a chunk_reset operation) and popping
continues from the next chunk. The chunk-chain fields themselves are
recorded literally in the packet; their linking invariant is an
assumption, not a pinned claim.

The record-table walk treats the head-field address as a possible
predecessor (HEAD): a bucket slot may hold HEAD, meaning the head
record is that bucket's first element, and storing a successor into
HEAD advances the head. flush returns (ops, state) where state holds
the final head, record count, tail counter and table.
"""

HEAD = "HEAD"

GUARD_OPEN = 0x606CA40
GUARD_CLOSE = 0x60D52F0
DESTROY_A = 0x5F04800
DESTROY_B = 0x5D8D820
BUILD = 0x5D4A6A0
EMIT = 0x5E4B7C0
TAIL_CALL = 0x60D57C0
RECORD_SIZE = 0x68
CHUNK_SIZE = 0x200
MASK64 = (1 << 64) - 1
MASK32 = (1 << 32) - 1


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
    _exact_int(BUILD, "build", 1 << 512, -(1 << 512))
    _exact_int(CHUNK_SIZE, "chunk size", 1 << 512, -(1 << 512))
    _exact_int(DESTROY_A, "destroy a", 1 << 512, -(1 << 512))
    _exact_int(DESTROY_B, "destroy b", 1 << 512, -(1 << 512))
    _exact_int(EMIT, "emit", 1 << 512, -(1 << 512))
    _exact_int(GUARD_CLOSE, "guard close", 1 << 512, -(1 << 512))
    _exact_int(GUARD_OPEN, "guard open", 1 << 512, -(1 << 512))
    _exact_str(HEAD, "head")
    _exact_int(MASK32, "mask32", 1 << 512, -(1 << 512))
    _exact_int(MASK64, "mask64", 1 << 512, -(1 << 512))
    _exact_int(RECORD_SIZE, "record size", 1 << 512, -(1 << 512))
    _exact_int(TAIL_CALL, "tail call", 1 << 512, -(1 << 512))

def _qword(value, name):
    _exact_str(name, "name")
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value & MASK64


def _dword(value, name):
    _exact_str(name, "name")
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value & MASK32


def _dispose_string(label, string):
    """Disposal operation for a (text, heap_capacity_or_None) string."""
    _exact_str(label, "label")
    if type(string) is not tuple:
        raise ValueError("string must be an exact tuple")
    _text, heap_cap = string
    if heap_cap is None:
        return ("dispose_string", label, "short")
    return ("dispose_string", label, "sized",
            (_qword(heap_cap, "string capacity") + 1) & MASK64)


def drain(chunks, label, destroy_size, entry_guard=True):
    """Drain one pending list; return the operation list.

    chunks is a list of chunks (each a list of elements, None = null
    slot). List A starts with a guard open; list B does not (its first
    pop follows list A's trailing open directly). Every pop is
    followed by a guard close and then the destroy or the null skip,
    and a guard open follows every element; the trailing open reads
    the cursor that sees the end. Popping the last slot of a chunk
    frees that chunk's 0x200 buffer before the guard close.
    """
    if isinstance(chunks, (list, tuple)) and type(chunks) not in (list, tuple):
        raise ValueError("chunks must be an exact chunk row")
    _exact_str(label, "label")
    _exact_int(destroy_size, "destroy_size", 1 << 512, -(1 << 512))
    _exact_bool(entry_guard, "entry_guard")
    ops = []
    if entry_guard:
        ops.append(("guard_open", GUARD_OPEN))
    for chunk in chunks:
        if not chunk:
            continue
        for position, element in enumerate(chunk):
            if position == len(chunk) - 1:
                ops.append(("chunk_reset", CHUNK_SIZE))
            ops.append(("guard_close", GUARD_CLOSE))
            if element is None:
                ops.append(("skip_null", label))
            else:
                ops.append(("destroy", label, destroy_size, element))
            ops.append(("guard_open", GUARD_OPEN))
    return ops


def unlink(table, head, record_id, records, modulus):
    """Remove record_id from its bucket chain; return (head, ops).

    table maps bucket index to a node id or HEAD. records maps node id
    to a dict with keys "next" and "key". The walk follows next links
    from the bucket slot until a node whose next equals the record;
    that node (or HEAD) is the predecessor. Stores are emitted in the
    binary's order: cross-bucket predecessor store, head store, bucket
    clear, predecessor link.
    """
    _exact_dict(table, "table")
    if isinstance(head, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int, float)) and type(head) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int, float, bool):
        raise ValueError("head must be exact")
    if isinstance(record_id, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int, float)) and type(record_id) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int, float, bool):
        raise ValueError("record_id must be exact")
    _exact_dict(records, "records")
    _exact_int(modulus, "modulus", 1 << 512, -(1 << 512))
    modulus = _qword(modulus, "table modulus")
    key = _qword(records[record_id]["key"], "record key")
    return _unlink(table, head, record_id, records, modulus, key)


def _unlink(table, head, record_id, records, modulus, key):
    _exact_dict(table, "table")
    if isinstance(head, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int, float)) and type(head) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int, float, bool):
        raise ValueError("head must be exact")
    if isinstance(record_id, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int, float)) and type(record_id) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int, float, bool):
        raise ValueError("record_id must be exact")
    _exact_dict(records, "records")
    _exact_int(modulus, "modulus", 1 << 512, -(1 << 512))
    _exact_int(key, "key", 1 << 512, -(1 << 512))
    ops = []
    record = records[record_id]
    index = key % modulus
    bucket_head = table.get(index)

    def nxt(node):
        return head if node == HEAD else records[node]["next"]

    cur = bucket_head
    while True:
        following = nxt(cur)
        if following == record_id:
            pred = cur
            break
        if following is None:
            raise ValueError("record not present in its bucket chain")
        cur = following
    succ = record["next"]
    if pred == bucket_head:
        if succ is None:
            if pred == HEAD:
                head = succ
                ops.append(("store", ("head",), succ))
            table[index] = None
            ops.append(("store", ("bucket", index), None))
        else:
            succ_index = _qword(records[succ]["key"], "record key") % modulus
            if succ_index != index:
                table[succ_index] = pred
                ops.append(("store", ("bucket", succ_index), pred))
                if bucket_head == HEAD:
                    head = succ
                    ops.append(("store", ("head",), succ))
                table[index] = None
                ops.append(("store", ("bucket", index), None))
        if pred == HEAD:
            head = succ
        else:
            records[pred]["next"] = succ
        ops.append(("store", ("next", pred), succ))
    else:
        if succ is not None:
            succ_index = _qword(records[succ]["key"], "record key") % modulus
            if succ_index != index:
                table[succ_index] = pred
                ops.append(("store", ("bucket", succ_index), pred))
        if pred == HEAD:
            head = succ
        else:
            records[pred]["next"] = succ
        ops.append(("store", ("next", pred), succ))
    return head, ops


def flush(chunks_a, chunks_b, records, table, modulus, head, count,
          tail_counter, build=None):
    """Run the whole 0x5d52e60 behaviour; return (ops, state).

    records maps node id to a dict with keys "next", "key", "str_a",
    "str_b" (each a (text, heap_capacity_or_None) pair), "f50", "f58",
    "f60". table maps bucket index to a node id or HEAD. build, when
    given, maps a record string's text to an output (text,
    heap_capacity_or_None) pair; by default outputs stay in short form.
    """
    _exact_dict(records, "records")
    _exact_dict(table, "table")
    if isinstance(head, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int, float)) and type(head) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int, float, bool):
        raise ValueError("head must be exact")
    _exact_tables()
    if build is None:
        def build(text):
            return (text, None)
    ops = []
    ops.extend(drain(chunks_a, "A", 0x58, entry_guard=True))
    ops.extend(drain(chunks_b, "B", 0x290, entry_guard=False))
    # The first count check at 0x5d52f80 follows both drains.
    count = _qword(count, "record count")
    table = dict(table)
    if count:
        records = {k: dict(v) for k, v in records.items()}
    while count > 0:
        if head is None:
            raise ValueError("record count nonzero but head is null")
        record = records[head]
        out_a = build(record["str_a"][0])
        ops.append(("build", "A", record["str_a"][0]))
        out_b = build(record["str_b"][0])
        ops.append(("build", "B", record["str_b"][0]))
        # Preserve the registers loaded at 0x5d5300d..0x5d53032 before
        # division and unlinking. The record is freed before the callback.
        f58 = _qword(record["f58"], "f58")
        divisor = _qword(modulus, "table modulus")
        f50 = _dword(record["f50"], "f50")
        key = _qword(record["key"], "record key")
        f60 = _dword(record["f60"], "f60")
        removed = head
        head, link_ops = _unlink(table, head, removed, records, divisor, key)
        ops.extend(link_ops)
        ops.append(_dispose_string("B", record["str_b"]))
        ops.append(_dispose_string("A", record["str_a"]))
        ops.append(("free", RECORD_SIZE, removed))
        count -= 1
        ops.append(("count", count))
        ops.append(("guard_close", GUARD_CLOSE))
        ops.append(("emit", EMIT, f60, out_a[0], out_b[0], f50, f58))
        ops.append(("guard_open", GUARD_OPEN))
        ops.append(_dispose_string("outB", out_b))
        ops.append(_dispose_string("outA", out_a))
    tail_counter = (_dword(tail_counter, "tail counter") - 1) & MASK32
    ops.append(("tail_count", tail_counter))
    ops.append(("tail_call", TAIL_CALL))
    ops.append(("tail_jump", GUARD_CLOSE))
    state = {"head": head, "count": count, "tail_counter": tail_counter,
             "table": table}
    return ops, state
