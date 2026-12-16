"""Python model of node #115's key-to-value lookup pair:
the key lookup routine at 0x5d8cf70 and the second-stage value
lookup at 0x5d8ce90, which the key lookup tail-jumps into on a
match (site 0x5d8cfea).

RE-001 work item: research/work-items/RE-001-key-value-lookup-115/.

Key lookup, stated literally. It takes a map object in rdi and a
key in rsi, where the key is a (pointer, length) pair: the key
bytes live at [key+0x00] and the length is the qword at
[key+0x08]. The map's qword at +0x18 decides the path: when it
is greater than 20 (unsigned) the hash path runs, otherwise the
small path runs.

Small path: the node chain starts at the qword at map+0x10.
Each node carries its successor at +0x00, its key bytes at
+0x08 and its key length at +0x10. Nodes are scanned in chain
order; a node matches when its length equals the key length and
either the length is zero (no memcmp is issued for an empty
key) or memcmp over exactly that many bytes reports equal. On
a match the dword at the node +0x28 is the id handed to the
value lookup; on exhaustion (a null head or a null successor)
the lookup returns 0 at once.

Hash path: the key bytes and length are passed to the _Hash_bytes
library call with seed 0xc70f6907 (a PLT call, not node logic;
the model takes its result as an input). The bucket count is
the qword at map+0x08 and the bucket array is the qword at
map+0x00; the bucket index is hash % bucket_count. A zero slot
means a miss. Otherwise the slot points at a header whose +0x00
field is the first node; each node carries its successor at
+0x00, its key bytes at +0x08, its key length at +0x10, its id
at +0x28 (dword) and its stored hash at +0x30. A node matches
when its stored hash equals the computed hash, its length
equals the key length, and either the length is zero or memcmp
over exactly that many bytes reports equal. Advancing past a
node stops with a miss when the successor is null or when the
successor's stored hash % bucket_count differs from the bucket
index (the bucket's nodes form one contiguous chain segment).
On a match the node's +0x28 dword is handed to the value
lookup.

Value lookup, stated literally. It takes the same map object in
rdi (the tail jump passes rdi unchanged) and the id in esi
(the dword is zero-extended). The qword at map+0x50 decides
the path.

Small path (flag zero): the value chain starts at the qword at
map+0x48. Each value node carries its successor at +0x00, its
id dword at +0x08 and its value pointer at +0x10. The first
node whose id equals the sought id yields its +0x10 value; a
null head or chain exhaustion returns 0. A matched node whose
+0x10 value is itself 0 therefore returns 0, exactly like a
miss.

Bucketed path (flag nonzero): the bucket count is the qword at
map+0x40 and the bucket array is the qword at map+0x38; the
bucket index is id % bucket_count. A zero slot means a miss.
Otherwise the slot points at a header whose +0x00 field is the
first value node, and nodes are scanned the same way as the
key hash path: advancing past a node stops with a miss when
the successor is null or when the successor's id %
bucket_count differs from the bucket index. On a match the
value is the matched node's +0x10 field, reached through its
predecessor's +0x00 field (for the first node, through the
header); if that predecessor field were null the binary would
return 0, which the model mirrors only for a null header slot
(the first node itself is dereferenced unchecked, see below).

Representation: maps, nodes and value nodes are dicts. A map
has keys "count" (+0x18), "small_head" (+0x10), "bucket_count"
(+0x08), "buckets" (+0x00, a list of headers or None),
"value_flag" (+0x50), "value_head" (+0x48),
"value_bucket_count" (+0x40) and "value_buckets" (+0x38, a list
of headers or None). A key node has "next", "key" (bytes),
"id" (dword int) and "hash" (stored hash int); a bucket header
has only "next". A value node has "next", "id" and "value"
(int, 0 for a null pointer). A missing map field raises
ValueError; the binary would simply read whatever bytes lie at
that address, so a missing field is a modelling gap, not a
binary behavior. Two inputs the binary dereferences without a
null check also raise in the model instead of faulting: a
bucket header whose +0x00 field is null, and a bucket count of
zero (a division by zero). The _Hash_bytes result and memcmp
are library behavior, not reconstructed here: the model takes
the hash as an argument and compares key bytes directly.

NOT claimed: what the map, its nodes, the keys or the ids
denote; the _Hash_bytes algorithm itself; any caller semantics
beyond the census (the nine key-lookup call sites and the
eight value-lookup call sites are recorded by address in the
packet's callers.tsv only); or the wrapper at 0x5d8cf30, which
calls the value lookup and stores its result but is not
modelled here.
"""

MASK64 = (1 << 64) - 1
MASK32 = (1 << 32) - 1
SMALL_LIMIT = 20
HASH_SEED = 0xC70F6907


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
    _exact_int(MASK32, "mask32", 1 << 512, -(1 << 512))
    _exact_int(MASK64, "mask64", 1 << 512, -(1 << 512))
    _exact_int(SMALL_LIMIT, "small limit", 1 << 512, -(1 << 512))

def _require(mapping, field):
    _exact_dict(mapping, "mapping")
    _exact_str(field, "field")
    if field not in mapping:
        raise ValueError("missing field %r" % field)
    return mapping[field]


def _exact(value, name):
    """Require an exact int field value; reject bool/float aliasing.

    bool is an int subclass, so True/False would otherwise read as
    1/0, and a float fails later with a TypeError from the bit ops.
    Both are rejected up front with ValueError. Out-of-range ints
    still wrap at native width (see the callers).
    """
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    _exact_str(name, "name")
    if type(value) is not int:
        raise ValueError("%s must be an exact int, got %s"
                         % (name, type(value).__name__))
    return value


def _bucket_index(hash_value, bucket_count):
    _exact_int(hash_value, "hash_value", 1 << 512, -(1 << 512))
    _exact_int(bucket_count, "bucket_count", 1 << 512, -(1 << 512))
    # Both operands are qwords in the binary (div %rbp at
    # 0x5d8d023, div %r9 at 0x5d8ced0), so they are read at
    # 64-bit width before the division.
    hash_value = _exact(hash_value, "hash_value")
    bucket_count = _exact(bucket_count, "bucket_count")
    bucket_count &= MASK64
    if bucket_count == 0:
        raise ValueError("bucket count is zero (binary would fault)")
    return (hash_value & MASK64) % bucket_count


def _advance_hash_node(node, bucket_index, bucket_count):
    """Return the next key node, or None on a binary miss stop.

    The binary stops with a miss when the successor is null or
    when the successor's stored hash % bucket_count differs from
    the bucket index.
    """
    _exact_dict(node, "node")
    _exact_int(bucket_index, "bucket_index", 1 << 512, -(1 << 512))
    _exact_int(bucket_count, "bucket_count", 1 << 512, -(1 << 512))
    nxt = node["next"]
    if nxt is None:
        return None
    if _bucket_index(nxt["hash"], bucket_count) != bucket_index:
        return None
    return nxt


def lookup_id(map_obj, key, hash_value):
    """Run the 0x5d8cf70 key lookup; return the id dword or None.

    Returns None exactly where the binary returns 0 without
    reaching the value lookup (a miss). On a match returns the
    matched node's +0x28 dword.
    """
    _exact_dict(map_obj, "map_obj")
    if type(key) is not bytes:
        raise ValueError("key must be exact bytes")
    _exact_int(hash_value, "hash_value", 1 << 512, -(1 << 512))
    _exact_tables()
    # The count is the qword at map+0x18, compared unsigned
    # against 20 (cmpq $0x14,0x18(%rdi); ja at 0x5d8cf88), so
    # it is read at 64-bit width: -1 takes the hash path and
    # 2**64 + 3 reads back as 3.
    count = _exact(_require(map_obj, "count"), "count") & MASK64
    # The computed hash is the qword _Hash_bytes returns in rax.
    hash_value = _exact(hash_value, "hash_value") & MASK64
    if count > SMALL_LIMIT:
        bucket_count = _require(map_obj, "bucket_count")
        buckets = _require(map_obj, "buckets")
        bucket_index = _bucket_index(hash_value, bucket_count)
        if bucket_index >= len(buckets):
            raise ValueError("bucket index out of range")
        header = buckets[bucket_index]
        if header is None:
            return None
        node = header["next"]
        if node is None:
            raise ValueError("bucket header with a null first node")
        while True:
            # The stored hash is the qword at node+0x30
            # (mov 0x30(%rbx),%rcx; cmp %rcx,%r14 at 0x5d8d05f).
            if _exact(node["hash"], "hash") & MASK64 == hash_value and len(node["key"]) == len(key):
                if len(key) == 0 or node["key"] == key:
                    return _exact(node["id"], "id") & MASK32
            node = _advance_hash_node(node, bucket_index, bucket_count)
            if node is None:
                return None
    head = _require(map_obj, "small_head")
    node = head
    while node is not None:
        if len(node["key"]) == len(key):
            if len(key) == 0 or node["key"] == key:
                return _exact(node["id"], "id") & MASK32
        node = node["next"]
    return None


def value_lookup(map_obj, wanted_id):
    """Run the 0x5d8ce90 value lookup; return the value or 0."""
    _exact_dict(map_obj, "map_obj")
    _exact_int(wanted_id, "wanted_id", 1 << 512, -(1 << 512))
    _exact_tables()
    wanted_id = _exact(wanted_id, "wanted_id") & MASK32
    # The flag is the qword at map+0x50 (cmpq $0x0,0x50(%rdi)
    # at 0x5d8ce94), so 2**64 reads back as zero.
    flag = _exact(_require(map_obj, "value_flag"), "value_flag") & MASK64
    if flag == 0:
        node = _require(map_obj, "value_head")
        while node is not None:
            if _exact(node["id"], "id") & MASK32 == wanted_id:
                # The value is the qword at node+0x10
                # (mov 0x10(%rcx),%rcx at 0x5d8cebd).
                return _exact(node["value"], "value") & MASK64
            node = node["next"]
        return 0
    bucket_count = _require(map_obj, "value_bucket_count")
    buckets = _require(map_obj, "value_buckets")
    bucket_index = _bucket_index(wanted_id, bucket_count)
    if bucket_index >= len(buckets):
        raise ValueError("bucket index out of range")
    header = buckets[bucket_index]
    if header is None:
        return 0
    prev = header
    node = header["next"]
    if node is None:
        raise ValueError("bucket header with a null first node")
    while True:
        if _exact(node["id"], "id") & MASK32 == wanted_id:
            # The binary reaches the value through the
            # predecessor's +0x00 field; that field is this
            # node by construction, so its +0x10 is the value.
            if prev["next"] is None:
                return 0
            return _exact(node["value"], "value") & MASK64
        nxt = node["next"]
        if nxt is None:
            return 0
        # The successor id is loaded as a dword and
        # zero-extended before the division (mov 0x8(%r8),%edi
        # at 0x5d8cef5; div %r9 at 0x5d8cf00).
        if _bucket_index(_exact(nxt["id"], "id") & MASK32, bucket_count) != bucket_index:
            return 0
        prev, node = node, nxt


def lookup(map_obj, key, hash_value):
    """Run the whole pair end to end: key -> id -> value, or 0."""
    _exact_dict(map_obj, "map_obj")
    if type(key) is not bytes:
        raise ValueError("key must be exact bytes")
    _exact_int(hash_value, "hash_value", 1 << 512, -(1 << 512))
    _exact_tables()
    found = lookup_id(map_obj, key, hash_value)
    if found is None:
        return 0
    return value_lookup(map_obj, found)
