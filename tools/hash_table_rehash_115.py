"""Model of the node #115 hash-table rehash at 0x5f0e520 (RE-001).

Window 0x5f0e520..0x5f0e65d (317 bytes), extracted from the
digest-verified work binary work/hl-node-115.bin. Packet:
research/work-items/RE-001-hash-rehash-115/.

Layout (this-relative, as observed in-window):
  +0x00  bucket-array pointer (old array on entry, new array on exit)
  +0x08  bucket count (old on entry, new count on exit)
  +0x10  list-head field (old head on entry, detached to 0, rebuilt)
  +0x28  field restored by the exception landing pad only (see below)
  +0x30  embedded single-bucket slot (the new array when count == 1)

Nodes form one global singly linked list via their +0x00 next field
and carry their hash code in +0x20. Bucket slots do NOT hold first
nodes: each slot holds the node PRECEDING the bucket's first node
(the "before" node). For a bucket whose first node is the list head,
the slot holds the address of the head field itself (+0x10) — the
HEAD sentinel below.

Literal in-window behavior, in order:
  1. count == 1: the embedded slot (+0x30) is cleared to 0 and used
     as the one-slot new array; no heap allocation happens.
  2. count >= 2**60: count in [2**60, 2**61) raises BadAlloc, count
     >= 2**61 raises BadArrayNewLength (the byte size count*8 would
     overflow). Otherwise a count*8-byte array is allocated and
     zeroed (operator new + memset).
  3. The old list is detached (head field zeroed) and every node is
     reinserted: bucket = hash % new_count (a 64-bit div; count 0
     with a non-empty list faults there, modelled as
     ZeroDivisionError). For an occupied bucket the node is spliced
     directly after the slot's before-node. For an empty bucket the
     node becomes the new list head, the slot takes the HEAD
     sentinel, and — only when the node has a successor — the slot
     of the most recently started bucket (initially bucket 0) is
     rewritten to this node; that bucket index is then updated to
     the current bucket. The occupied path does NOT update it.
  4. The old array is released with sized delete[] (old_count * 8
     bytes) unless the old array pointer equals the embedded slot
     address (+0x30); then the new count and array are installed.

Exception path (landing pad 0x5f0e630, covering the region from the
operator-new call through the install, per the decoded LSDA at
0x414a94): any exception there runs __cxa_begin_catch, copies *r12
into this+0x28, and rethrows. r12 is the new array once allocation
succeeded, and the original third argument when allocation itself
throws. The caller at 0x5f0e7e0 passes a pointer to the value of
this+0x28 saved before _M_need_rehash. We model the two size throws
and operator new failure. No later throwing operation is assumed.
"""

HEAD = object()
_NO_SNAPSHOT = object()

MASK64 = (1 << 64) - 1


class BadAlloc(Exception):
    """__throw_bad_allocv: count in [2**60, 2**61)."""


class BadArrayNewLength(Exception):
    """__throw_bad_array_new_lengthv: count >= 2**61."""


class Node:
    """One table node: hash code (+0x20) and next pointer (+0x00)."""

    def __init__(self, hash_code, nxt=None):
        _exact_int(hash_code, "hash_code", 1 << 512, -(1 << 512))
        if nxt is not None:
            _exact_obj(nxt, "nxt")
        self.hash_code = hash_code
        self.next = nxt

    def __repr__(self):
        return "Node(%r)" % (self.hash_code,)


class Table:
    """The table object. `buckets` slots hold HEAD, a Node, or None.

    `embedded` is True when `buckets` is the embedded single slot
    (installed by a previous count-1 rehash), which decides whether
    the old array is freed. `field_0x28` is untouched by the normal
    path; only the landing pad writes it.
    """

    def __init__(self, buckets, bucket_count, head,
                 embedded=False, field_0x28=None):
        if type(buckets) not in (list, tuple):
            raise ValueError("buckets must be an exact list or tuple")
        _exact_int(bucket_count, "bucket_count", 1 << 512, -(1 << 512))
        if head is not None:
            _exact_obj(head, "head")
        _exact_bool(embedded, "embedded")
        if field_0x28 is not None:
            if type(field_0x28) is bool or type(field_0x28) is float or (isinstance(field_0x28, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(field_0x28) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
                raise ValueError("field_0x28 must be exact")
        self.buckets = buckets
        self.bucket_count = bucket_count
        self.head = head
        self.embedded = embedded
        self.field_0x28 = field_0x28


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
    _exact_int(MASK64, "mask64", 1 << 512, -(1 << 512))

def _allocate_buckets(count):
    _exact_int(count, "count", 1 << 512, -(1 << 512))
    if count >= (1 << 61):
        raise BadArrayNewLength(count)
    if count >= (1 << 60):
        raise BadAlloc(count)
    return [None] * count


def rehash(table, new_count, saved_field_0x28=_NO_SNAPSHOT):
    """Rebuild the table, restoring the caller's snapshot on allocation failure.

    Two-argument callers supply no policy change to undo. An explicitly
    supplied None, like any opaque policy value, is a valid snapshot.
    """
    _exact_obj(table, "table")
    _exact_int(new_count, "new_count", 1 << 512, -(1 << 512))
    if type(saved_field_0x28) is bool or type(saved_field_0x28) is float or (isinstance(saved_field_0x28, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(saved_field_0x28) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("saved_field_0x28 must be exact")
    _exact_tables()
    if type(new_count) is not int:
        # Exact int only: the count is a plain qword (this+0x08), but
        # an int subclass masks through its own __and__, so a spelling
        # of 2 can reach the count==1 embedded path and a spelling of
        # 2**61 can mask under the BadArrayNewLength threshold. Bool
        # is a subclass spelling and is refused by the same check.
        raise ValueError(
            "bucket count %r is not an integer qword" % (new_count,))
    new_count &= MASK64
    if new_count == 1:
        new_buckets = [None]
        embedded_new = True
    else:
        try:
            new_buckets = _allocate_buckets(new_count)
        except (BadAlloc, BadArrayNewLength, MemoryError):
            # At 0x5f0e63c R12 still points to the caller's saved qword.
            if saved_field_0x28 is not _NO_SNAPSHOT:
                table.field_0x28 = saved_field_0x28
            raise
        embedded_new = False

    # Collect and validate the old list before detaching it: a
    # non-integer hash code is otherwise discovered mid-loop, after
    # earlier nodes have been spliced and their next fields rewired
    # (losing the rest of the chain), and a cyclic list never
    # terminates the collection walk. Both are model-side guards,
    # like the distinct-key walk's cycle check; the binary faults or
    # loops on such state. Valid lists detach and reinsert exactly
    # as before, including the count-0 div fault after the detach.
    nodes = []
    seen = set()
    cur = table.head
    while cur is not None:
        if id(cur) in seen:
            raise ValueError("node list does not terminate")
        seen.add(id(cur))
        # Read the hash code exactly once and snapshot it: the value
        # validated here must be the value bucketed below. A node
        # whose hash_code attribute changes between reads (e.g. a
        # property) would otherwise be bucketed by an unvalidated
        # second value -- or crash mid-loop, after the detach and
        # earlier splices have already rewired the chain this
        # pre-validation exists to protect.
        hash_code = cur.hash_code
        if type(hash_code) is not int:
            # Exact int only: the hash is a plain qword (node+0x20),
            # but an int subclass masks through its own __and__, so
            # the bucketed value (hash & MASK64) % new_count is not
            # the validated hash the snapshot above exists to pin.
            raise ValueError(
                "hash code %r is not an integer qword" % (hash_code,))
        nodes.append((cur, hash_code & MASK64))
        cur = cur.next

    # Detach the old list (this+0x10 = 0) and walk it in order.
    table.head = None

    prev_started = 0
    for node, hash_qword in nodes:
        if new_count == 0:
            raise ZeroDivisionError("hash %% 0: div faults in-window")
        bkt = hash_qword % new_count
        before = new_buckets[bkt]
        if before is not None:
            if before is HEAD:
                node.next = table.head
                table.head = node
            else:
                node.next = before.next
                before.next = node
        else:
            node.next = table.head
            table.head = node
            new_buckets[bkt] = HEAD
            if node.next is not None:
                new_buckets[prev_started] = node
            prev_started = bkt

    freed = not table.embedded
    table.buckets = new_buckets
    table.bucket_count = new_count
    table.embedded = embedded_new
    return {"freed_old_array": freed, "bucket_count": new_count,
            "embedded": embedded_new}
