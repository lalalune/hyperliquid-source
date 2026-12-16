"""Python model of node #115 hash-table find-or-insert (0x5f0e660).

RE-001 work item. The model follows the window's observed behavior,
not a C++ spelling: the exact standard-library name of the container
is inference, the mechanics below are the window's.

Observed layout
---------------
Container (``this``):
  +0x00  bucket array (slots hold a before-node, or the address of
         the +0x10 head field for a bucket whose first node is the
         list head, or null for a never-touched bucket)
  +0x08  bucket count
  +0x10  list-head field (the before-begin node)
  +0x18  element count (incremented only on insert, never on a hit)
  +0x20  rehash-policy object (passed to _M_need_rehash)
  +0x28  field whose value is copied to a stack slot before
         _M_need_rehash and whose address is passed to the rehash
         callee (0x5f0e520, mapped by the neighbouring RE-001 packet);
         the callee's landing pad writes the saved value back to
         this+0x28, so the argument reads as a restore pointer.

Node:
  +0x00  next node (or null)
  +0x08  key pointer (the key bytes in this model)
  +0x10  key length
  +0x18  mapped-value slot; the function returns its address
  +0x20  hash code (compared as a full 64-bit word against the
         zero-extended 32-bit hash from the hash call)

Behavior (one function, end to end)
-----------------------------------
1. Hash the key: the window calls 0x61c34a0 with (key pointer,
   key length, 0x18d). The hash body is cited by contract here (as
   in the neighbouring packets); the model takes the resulting
   32-bit hash as an input, so the table mechanics are testable
   without re-proving the hash.
2. Bucket = hash % bucket_count (a 64-bit division with no zero
   guard in-window; a zero bucket count faults, mirrored here by
   Python's ZeroDivisionError).
3. Walk the bucket's run: from the slot's before-node, each
   candidate must match the full hash code, then the key length,
   then the key bytes (memcmp). Advancing moves to the next node;
   the walk ends (insert path) when the next node is null or
   belongs to a different bucket.
4. Hit: return the node's mapped-value slot (the node object here).
5. Miss: allocate a 0x28-byte node, copy the 16-byte key record,
   zero the mapped-value slot, ask _M_need_rehash(bucket_count,
   element_count, 1); when it reports a new count, call the rehash
   callee with (new_count, saved this+0x28) and recompute the
   bucket under the new count. Then splice the node in:
   - empty slot: the node becomes the list head; the old head's
     bucket slot (when the old head exists) is rewritten to the
     new node first, then this bucket's slot is set to the head
     field address (so a same-bucket old head ends up pointing at
     the head field, not at the new node);
   - occupied slot: the slot value is re-read at insert time and
     the node is spliced directly after that before-node (or after
     the head field when the slot holds the head address) -- even
     when the walk ended at a foreign-bucket node or at null, the
     splice position comes from the slot, not from the walk.
   The element count increments and the new node's mapped-value
   slot address is returned.
6. Cleanup: a throw from _M_need_rehash or the rehash callee runs
   the landing pad at 0x5f0e84e, which deletes the new node with
   the sized operator delete (0x28 bytes) and resumes unwinding.
   Python propagates the failure without linking the pending node.
   The rehash callee restores the saved field on allocation failure.
   Native deallocation and the policy implementation are outside
   this model.
"""

if __package__:
    from .hash_table_rehash_115 import HEAD, Table as _Table, rehash as _reference_rehash
else:
    from hash_table_rehash_115 import HEAD, Table as _Table, rehash as _reference_rehash


MASK64 = (1 << 64) - 1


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

def _qword(name, value):
    _exact_str(name, "name")
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError("%s is not a qword: %r" % (name, value))
    return value & MASK64


class Node(object):
    """One hash-table node (offsets +0x00/+0x08/+0x10/+0x18/+0x20)."""

    def __init__(self, key, hash_code):
        if type(key) is not bytes:
            raise ValueError("key must be exact bytes")
        _exact_int(hash_code, "hash_code", 1 << 512, -(1 << 512))
        self.key = key            # bytes; +0x08 pointer, +0x10 length
        self.hash_code = hash_code  # +0x20
        self.value = 0            # +0x18 mapped-value slot
        self.next = None          # +0x00

    def __repr__(self):
        return "Node(%r, hash=%r)" % (self.key, self.hash_code)


class Table(_Table):
    """Container fields +0x00/+0x08/+0x10/+0x18 (+0x28 saved field)."""

    def __init__(self, bucket_count, field_0x28=None):
        _exact_int(bucket_count, "bucket_count", 1 << 512, -(1 << 512))
        if field_0x28 is not None:
            if type(field_0x28) is bool or type(field_0x28) is float or (isinstance(field_0x28, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(field_0x28) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
                raise ValueError("field_0x28 must be exact")
        bucket_count = _qword("bucket_count", bucket_count)
        super().__init__([None] * bucket_count, bucket_count, None,
                         field_0x28=field_0x28)
        self.size = 0  # +0x18

    def nodes_in_order(self):
        out = []
        cur = self.head
        while cur is not None:
            out.append(cur)
            cur = cur.next
        return out


def _deref(marker, head):
    """What a slot's before-node points at: the bucket's first node."""
    _exact_obj(marker, "marker")
    if head is not None:
        _exact_obj(head, "head")
    if marker is HEAD:
        return head
    return marker.next


def _set_next(marker, table, node):
    """Store ``node`` as the successor of a slot's before-node."""
    _exact_obj(marker, "marker")
    _exact_obj(table, "table")
    _exact_obj(node, "node")
    if marker is HEAD:
        table.head = node
    else:
        marker.next = node


def find_or_insert(table, key, hash_code, need_rehash, rehash=None):
    """Find ``key`` or insert it; return ``(node, was_inserted)``.

    ``need_rehash(bucket_count, element_count, 1)`` must return
    ``(needed, new_count)`` like _M_need_rehash. ``rehash`` defaults
    to :func:`_reference_rehash` and is called as
    ``rehash(table, new_count, saved_field_0x28)``.
    """
    _exact_obj(table, "table")
    if type(key) is not bytes:
        raise ValueError("key must be exact bytes")
    _exact_int(hash_code, "hash_code", 1 << 512, -(1 << 512))
    _exact_callable(need_rehash, "need_rehash")
    if rehash is not None:
        _exact_callable(rehash, "rehash")
    _exact_tables()
    if rehash is None:
        rehash = _reference_rehash
    # The hash code is compared and divided as a full qword.
    hash_code = _qword("hash_code", hash_code)
    count = len(table.buckets)
    bucket = hash_code % count  # no zero guard in-window
    marker = table.buckets[bucket]
    if marker is not None:
        cur = _deref(marker, table.head)
        while True:
            if cur is None:
                break
            if _qword("node hash_code", cur.hash_code) != hash_code:
                pass  # advance below
            elif len(cur.key) != len(key) or cur.key != key:
                pass  # advance below (length check, then memcmp)
            else:
                return cur, False
            nxt = cur.next
            if nxt is None:
                break
            if _qword("node hash_code", nxt.hash_code) % count != bucket:
                break  # the bucket's run has ended
            cur = nxt
    # Miss: allocate the node, copy the key record, zero the value.
    # NOTE: the splice below re-reads the slot value (as the window
    # does at 0x5f0e7af); it does NOT splice after the last walked
    # node. A run that ends at a foreign-bucket node still inserts
    # directly after the bucket's before-node.
    # Element count (+0x18) is read only on the miss path; validate
    # it before the policy call so a refusal leaves the table alone.
    size = _qword("element_count", table.size)
    node = Node(key, hash_code)
    saved = table.field_0x28  # copied to a stack slot before the call
    needed, new_count = need_rehash(len(table.buckets), size, 1)
    if needed:
        rehash(table, new_count, saved)
        bucket = hash_code % len(table.buckets)  # recomputed, as in-window
        marker = table.buckets[bucket]
    if marker is None:
        old_head = table.head
        table.head = node
        node.next = old_head
        if old_head is not None:
            # Old head's bucket slot first, then this slot: a
            # same-bucket old head ends up pointing at the head
            # field, not at the new node.
            table.buckets[_qword("node hash_code", old_head.hash_code)
                          % len(table.buckets)] = node
        table.buckets[bucket] = HEAD
    else:
        node.next = _deref(marker, table.head)
        _set_next(marker, table, node)
    table.size = (size + 1) & MASK64
    return node, True
