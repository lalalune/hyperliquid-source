"""Python model of the node #115 two-collection element destroy at 0x5d5e860.

The routine takes one object pointer in rdi and returns void. It
destroys two collections of 0x3f0-byte elements that live on the
same object, in two phases, and writes nothing else:

Phase A -- counted drain, in reverse. The count is the qword at
obj+0x00 and the base is the qword at obj+0x1f88. While the count
is nonzero, the routine decrements the stored count first, then
destroys the element at base + (count - 1) * 0x3f0. The stride
computation in the bytes is (count - 1) * 64 - (count - 1), then
times 16, which is (count - 1) * 0x3f0. So element count-1 is
destroyed first and element 0 last, and the stored count ends at
0. The counted base buffer itself is never freed.

Phase B -- range destroy, forward. The begin pointer is the qword
at obj+0x1f90 and the end pointer the qword at obj+0x1f98, both
read once at phase entry. If begin == end nothing is destroyed
and the routine returns. Otherwise each element from begin,
advancing by 0x3f0, is destroyed until the cursor equals end,
and then begin is stored into obj+0x1f98, so the range is left
empty (end = begin). The range storage itself is never freed,
and the object itself is never deleted.

Per element, the field sequence is the one open PR #2421 pins for
a single object (same offsets, same order), reproduced here
because it is literally this routine's loop body in both phases:
three string fields (+0x3b8, +0x398, +0x368), two tree lists
(+0x318, then +0x2e8), then fifteen string fields in descending
offset order (+0x2b8 down to +0x00).

Per tree list the routine walks the +0x10 chain inline: per node,
the child list at node+0x18 is handed to the 0x5d4cfd0 teardown
(pinned by open PR #2409, referenced here, not re-claimed), then
string B is disposed, string A is disposed, the node is deleted
with size 0x60, and the walk advances to the +0x10 successor
loaded before the node's own deletes. A null list head destroys
nothing.

A string field is a std::string-shaped triple: pointer at +X,
size at +X+0x08, capacity-or-inline at +X+0x10. It is inline
exactly when its stored pointer equals the address of its own
capacity/inline slot; a heap string is freed as
delete(ptr, capacity + 1). For the element's +0x00 field the
inline case rejoins the loop-head count test through a separate
tail block (0x5d5ef50) while the heap case deletes then rejoins
it directly; both paths are the same loop test.

The model raises ValueError on a missing field, a cyclic tree,
a dangling (unknown) node reference, a counted collection whose
element list length differs from its count, a nonzero count with
no counted base, or a nonzero range with no range begin; the
binary would dereference or loop on such inputs instead.
"""

STRINGS_BEFORE_TREES = (0x3B8, 0x398, 0x368)
TREE_OFFSETS = (0x318, 0x2E8)
STRINGS_AFTER_TREES = (0x2B8, 0x298, 0x278, 0x258, 0x238, 0x218,
                       0x1F8, 0x1D8, 0x1B8, 0x198, 0x178, 0x158,
                       0x40, 0x20, 0x00)
STRING_OFFSETS = STRINGS_BEFORE_TREES + STRINGS_AFTER_TREES
ELEMENT_STRIDE = 0x3F0
NODE_SIZE = 0x60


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
    _exact_int(ELEMENT_STRIDE, "element stride", 1 << 512, -(1 << 512))
    _exact_int(MASK64, "mask64", 1 << 512, -(1 << 512))
    _exact_int(NODE_SIZE, "node size", 1 << 512, -(1 << 512))
    _exact_tuple(STRINGS_AFTER_TREES, "strings after trees")
    _exact_pinned(STRINGS_AFTER_TREES, "strings after trees")
    _exact_tuple(STRINGS_BEFORE_TREES, "strings before trees")
    _exact_pinned(STRINGS_BEFORE_TREES, "strings before trees")
    _exact_tuple(STRING_OFFSETS, "string offsets")
    _exact_pinned(STRING_OFFSETS, "string offsets")
    _exact_tuple(TREE_OFFSETS, "tree offsets")
    _exact_pinned(TREE_OFFSETS, "tree offsets")

def _qword(value, name):
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    _exact_str(name, "name")
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value & MASK64


class StringField:
    """A std::string-shaped field: 'inline' or 'heap' with capacity."""

    def __init__(self, kind, capacity=0):
        _exact_str(kind, "kind")
        if type(kind) is not str or kind not in ("inline", "heap"):
            raise ValueError("bad string kind %r" % (kind,))
        self.kind = kind
        self.capacity = capacity

    def delete_size(self):
        if type(self.kind) is not str or self.kind not in ("inline", "heap"):
            raise ValueError("bad string kind %r" % (self.kind,))
        if self.kind != "heap":
            return None
        return (_qword(self.capacity, "string capacity") + 1) & MASK64


class Node:
    """One 0x60-byte tree node. `label` only identifies deletes."""

    def __init__(self, label, child=None, nxt=None, str_a=None, str_b=None):
        _exact_str(label, "label")
        self.label = label
        self.child = child
        self.next = nxt
        self.str_a = str_a if str_a is not None else StringField("inline")
        self.str_b = str_b if str_b is not None else StringField("inline")


def _check_string(field):
    _exact_obj(field, "field")
    if type(field) is not StringField:
        raise ValueError("bad string field %r" % (field,))
    field.delete_size()


def _check_list(head, seen):
    if head is not None:
        _exact_obj(head, "head")
    if type(seen) is not set:
        raise ValueError("seen must be an exact set")
    node = head
    while node is not None:
        if type(node) is not Node:
            raise ValueError("dangling node reference")
        if id(node) in seen:
            raise ValueError("cyclic tree at node %r" % (node.label,))
        if type(node.label) is not str:
            raise ValueError("node label must be a string")
        seen.add(id(node))
        _check_list(node.child, seen)
        _check_string(node.str_b)
        _check_string(node.str_a)
        node = node.next


def _check_element(element, seen):
    _exact_dict(element, "element")
    if type(seen) is not set:
        raise ValueError("seen must be an exact set")
    if type(element) is not dict or set(element) != {"trees", "strings"}:
        raise ValueError("element must carry 'trees' and 'strings'")
    if type(element["trees"]) is not dict or \
            set(element["trees"]) != set(TREE_OFFSETS) or \
            any(type(offset) is not int for offset in element["trees"]):
        raise ValueError("trees must carry exactly the two tree fields")
    if type(element["strings"]) is not dict or \
            set(element["strings"]) != set(STRING_OFFSETS) or \
            any(type(offset) is not int for offset in element["strings"]):
        raise ValueError("strings must carry exactly the eighteen "
                         "string fields")
    for offset in STRING_OFFSETS:
        _check_string(element["strings"][offset])
    for offset in TREE_OFFSETS:
        _check_list(element["trees"][offset], seen)


def _destroy_list(head, deletes, seen):
    if head is not None:
        _exact_obj(head, "head")
    _exact_list(deletes, "deletes")
    if type(seen) is not set:
        raise ValueError("seen must be an exact set")
    node = head
    while node is not None:
        if type(node) is not Node:
            raise ValueError("dangling node reference")
        if id(node) in seen:
            raise ValueError("cyclic tree at node %r" % (node.label,))
        seen.add(id(node))
        _destroy_list(node.child, deletes, seen)
        size = node.str_b.delete_size()
        if size is not None:
            deletes.append(("delete-string-B", node.label, size))
        size = node.str_a.delete_size()
        if size is not None:
            deletes.append(("delete-string-A", node.label, size))
        deletes.append(("delete-node", node.label, NODE_SIZE))
        node = node.next


def _destroy_element(element, deletes, seen):
    _exact_dict(element, "element")
    _exact_list(deletes, "deletes")
    if type(seen) is not set:
        raise ValueError("seen must be an exact set")
    for offset in STRINGS_BEFORE_TREES:
        size = element["strings"][offset].delete_size()
        if size is not None:
            deletes.append(("delete-string", "%#x" % offset, size))
    for offset in TREE_OFFSETS:
        _destroy_list(element["trees"][offset], deletes, seen)
    for offset in STRINGS_AFTER_TREES:
        size = element["strings"][offset].delete_size()
        if size is not None:
            deletes.append(("delete-string", "%#x" % offset, size))


def destroy_counted_and_range(obj):
    """Return the ordered delete list for one 0x5d5e860 run.

    obj is a dict with "count" (int), "counted_base_present"
    (bool), "counted_elements" (list, index order 0..count-1),
    "range_begin_present" (bool) and "range_elements" (list, in
    forward order). Shapes are read exactly (no subclass or
    dict-key aliasing) and both collections are validated before
    any delete is emitted. The input is not mutated. The returned list
    ends with ("reset-range-end", "begin") exactly when the range
    was non-empty, matching the store at 0x5d5ef39; no storage
    delete and no object delete ever appear.
    """
    _exact_dict(obj, "obj")
    _exact_tables()
    if type(obj) is not dict or set(obj) != {
            "count", "counted_base_present", "counted_elements",
            "range_begin_present", "range_elements"}:
        raise ValueError("obj must carry 'count', 'counted_base_present', "
                         "'counted_elements', 'range_begin_present' and "
                         "'range_elements'")
    count = obj["count"]
    counted = obj["counted_elements"]
    ranged = obj["range_elements"]
    count = _qword(count, "count")
    if type(counted) is not list or len(counted) != count:
        raise ValueError("counted element list length must equal count")
    if type(ranged) is not list:
        raise ValueError("range elements must be a list")
    if type(obj["counted_base_present"]) is not bool or \
            type(obj["range_begin_present"]) is not bool:
        raise ValueError("base/begin presence must be exact bools")
    if count > 0 and not obj["counted_base_present"]:
        raise ValueError("nonzero count with no counted base")
    if ranged and not obj["range_begin_present"]:
        raise ValueError("nonzero range with no range begin")
    seen = set()
    for element in counted:
        _check_element(element, seen)
    for element in ranged:
        _check_element(element, seen)
    deletes = []
    seen = set()
    for index in range(count - 1, -1, -1):
        _destroy_element(counted[index], deletes, seen)
    for element in ranged:
        _destroy_element(element, deletes, seen)
    if ranged:
        deletes.append(("reset-range-end", "begin"))
    return deletes
