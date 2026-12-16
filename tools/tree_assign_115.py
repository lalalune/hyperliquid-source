"""Node #115 0x60-byte tree assign: 0x5d4ea90 with its rebuilder 0x5d4e6a0.

RE-001 work item. Transliteration of the two routines, stated literally.

Node layout (from open PR #2409, referenced not re-claimed):
  +0x00 tag, +0x08 link, +0x10 next sibling, +0x18 first child,
  +0x20/+0x28/+0x30 string A, +0x40/+0x48/+0x50 string B.
A string is inline exactly when its pointer equals its own capacity
slot address; a heap string is freed as delete(ptr, capacity + 1).
The builder 0x5d4a6a0 (open PR #2409) copies length bytes and stores
them inline when the length is at most 15, else in a fresh heap
buffer; the model records a heap string's capacity as its length,
so its delete size is length + 1.

Container (header embedded at dst+0x08):
  +0x10 root, +0x18 last node of the root's +0x10 walk,
  +0x20 last node of the root's +0x18 walk, +0x28 node count.
A fresh root's link is the header address; an empty tree has root 0
and +0x18/+0x20 both equal to the header address.

Assign 0x5d4ea90, end to end:
  1. Self-assign (dst is src) returns with no effect.
  2. The old tree is detached into a stack pool pair: pool[0] is the
     old root, pool[1] is the old +0x20 node's +0x10 successor when
     that successor exists, else the old +0x20 node itself; the old
     root's link is cleared. The destination is reset to empty.
  3. When the source root exists, the rebuilder rebuilds it into the
     destination, reusing pool nodes while the pool lasts and
     allocating fresh 0x60-byte nodes after it runs dry. The
     destination's +0x10/+0x18/+0x20/+0x28 are then set from the
     rebuilt root and the source count.
  4. Whatever pool nodes remain are destroyed from pool[0]: per
     node, the +0x18 child subtree is torn down first (open PR
     #2409's teardown), then string B, then string A, then the
     node is deleted with size 0x60, advancing to the +0x10
     successor loaded before the node's own deletes.
  Observed consequence, stated plainly: a simple-case pop clears
  the new pool head's +0x10 link, and a splice-case pop clears
  the spliced node's +0x18 link. A node reachable only through
  a cleared link is then neither reused nor destroyed: it is
  orphaned by the binary's own cuts. Concretely, when the pool
  entry node has a later sibling in its chain, that later
  sibling (and any subtree under it) is orphaned as soon as the
  first pop runs; the leftover loop never reaches it because the
  entry's predecessor link was cut. The model reproduces this
  exactly as the branch code dictates; it is a property of the
  target's assign, not a modeling choice.

Rebuilder 0x5d4e6a0 (src, link, pool) -> node, end to end:
  * A pool node is taken by _pop below, or a fresh node is
    allocated when the pool is empty. A reused node's old strings
    are disposed (string B first, then string A) and both strings
    are rebuilt from the source node (string A first, then B).
    The tag is copied, link is the link argument, next and child
    start as 0.
  * The source's child subtree is rebuilt recursively and stored
    at the new node's +0x18.
  * Each source sibling is then rebuilt the same way: its link is
    the previous rebuilt sibling, the previous sibling's +0x10 is
    the new node, and its child subtree is rebuilt recursively.

_pop (the pool take, identical in the head and sibling paths):
  head = pool[1]; when head is 0 there is no node to take.
  nxt = head's link; pool[1] = nxt.
  When nxt is 0, pool[0] is cleared (the pool is empty).
  When nxt's child is head, the take splices: nxt's child is
  cleared; when nxt's next exists, pool[1] walks from that next
  node down its +0x18 child chain to the deepest node, and then
  to that deepest node's +0x10 successor when one exists.
  Otherwise (nxt's child is not head) nxt's +0x10 is cleared.
  The taken node is head in every case.

NOT claimed: what the trees/nodes/tags/strings denote, the
_M_create internals behind a heap string build, caller semantics
beyond the call sites, or behavior on cyclic structures (the
model raises on a repeated node instead of looping forever).
"""

HEADER = "header"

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
        raise ValueError("value must be exact text")
    if type(name) is not str:
        raise ValueError("name must be exact text")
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
    _exact_str(HEADER, "header")

def _exact(value, name, mask=(1 << 64) - 1):
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    _exact_str(name, "name")
    _exact_int(mask, "mask", 1 << 512, -(1 << 512))
    # A native field read exactly: bool/float spellings never
    # alias, wide values wrap to the field width.
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value & mask


def _exact_str(value, name):
    if type(value) is not str:
        raise ValueError("value must be exact text")
    if type(name) is not str:
        raise ValueError("name must be exact text")
    if type(value) is not str:
        raise ValueError("%s must be exact text" % name)
    return value



class Node:
    """One 0x60-byte node. ``link`` is a Node, HEADER, or None."""

    def __init__(self, label, tag=0, link=None, next_=None, child=None,
                 stra="", strb=""):
        _exact_str(label, "label")
        _exact_int(tag, "tag", 1 << 512, -(1 << 512))
        if link is not None and type(link).__name__ != "Node" and link != HEADER:
            raise ValueError("link must be an exact Node, the header or None")
        if next_ is not None and type(next_).__name__ != "Node":
            raise ValueError("next_ must be an exact Node or None")
        if child is not None and type(child).__name__ != "Node":
            raise ValueError("child must be an exact Node or None")
        _exact_str(stra, "stra")
        _exact_str(strb, "strb")
        self.label = _exact_str(label, "label")
        self.tag = _exact(tag, "tag")
        self.link = link
        self.next = next_
        self.child = child
        self.stra = _exact_str(stra, "string A")
        self.strb = _exact_str(strb, "string B")
        # Capacity of each string as built: inline strings carry no
        # heap buffer, so their dispose is a no-op; heap strings
        # free length + 1 bytes. The builder stores at most 15
        # bytes inline.
        self.stra_inline = len(stra) <= 15
        self.strb_inline = len(strb) <= 15

    def __repr__(self):
        return "Node(%r)" % (self.label,)


class Container:
    """A tree container: root, +0x18 slot, +0x20 slot, count."""

    def __init__(self, root=None, slot18=HEADER, slot20=HEADER, count=0):
        if root is not None and type(root).__name__ != "Node":
            raise ValueError("root must be an exact Node or None")
        if slot18 is not None and type(slot18).__name__ != "Node" and slot18 != HEADER:
            raise ValueError("slot18 must be an exact Node, the header or None")
        if slot20 is not None and type(slot20).__name__ != "Node" and slot20 != HEADER:
            raise ValueError("slot20 must be an exact Node, the header or None")
        _exact_int(count, "count", 1 << 512, -(1 << 512))
        self.root = root
        self.slot18 = slot18
        self.slot20 = slot20
        self.count = _exact(count, "count")


def _dispose(node, events):
    """Dispose one node's strings, B first then A (binary order)."""
    if type(node) is bool or type(node) is float or (isinstance(node, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(node) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("node must be exact")
    _exact_list(events, "events")
    if not node.strb_inline:
        events.append(("dispose", node.label, "B", len(node.strb) + 1))
    if not node.stra_inline:
        events.append(("dispose", node.label, "A", len(node.stra) + 1))


def _build(node, src):
    """Rebuild both strings from src (A first, then B)."""
    if type(node) is bool or type(node) is float or (isinstance(node, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(node) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("node must be exact")
    _exact_obj(src, "src")
    # Validate both source strings/tag before disposing/building
    # is the caller's job; re-read them exactly here too.
    _exact_str(src.stra, "string A")
    _exact_str(src.strb, "string B")
    _exact(src.tag, "tag")
    node.stra = src.stra
    node.stra_inline = len(src.stra) <= 15
    node.strb = src.strb
    node.strb_inline = len(src.strb) <= 15


def _pop(pool):
    """Take one node from the pool, or return None when empty."""
    _exact_list(pool, "pool")
    head = pool[1]
    if head is None:
        return None
    nxt = head.link
    pool[1] = nxt
    if nxt is None:
        pool[0] = None
        return head
    if nxt.child is head:
        rdx = nxt.next
        nxt.child = None
        if rdx is None:
            return head
        rax = rdx.child
        pool[1] = rdx
        if rax is not None:
            while True:
                rdx = rax
                rax = rax.child
                if rax is None:
                    break
            pool[1] = rdx
        rax = rdx.next
        if rax is None:
            return head
        pool[1] = rax
        return head
    nxt.next = None
    return head


def _teardown(node, events, seen):
    """Open PR #2409's teardown: child, B, A, delete 0x60, next."""
    if type(node) is bool or type(node) is float or (isinstance(node, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(node) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("node must be exact")
    _exact_list(events, "events")
    if type(seen) not in (list, tuple, set, frozenset):
        raise ValueError("seen must be an exact container")
    while node is not None:
        if id(node) in seen:
            raise ValueError("cyclic tree")
        seen.add(id(node))
        nxt = node.next
        _teardown(node.child, events, seen)
        _dispose(node, events)
        events.append(("delete", node.label, 0x60))
        node = nxt


def _validate_tree(node, seen=None):
    if type(node) is bool or type(node) is float or (isinstance(node, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(node) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("node must be exact")
    if seen is not None:
        if type(seen) not in (list, tuple, set, frozenset):
            raise ValueError("seen must be an exact container")
    # Whole-tree exactness before any pool node is disposed. One
    # shared seen set: a node reachable twice (cycle or DAG) is
    # refused, as a tree node carries a single link.
    seen = set() if seen is None else seen
    while node is not None:
        if id(node) in seen:
            raise ValueError("cyclic tree")
        seen.add(id(node))
        _exact_str(node.label, "label")
        _exact(node.tag, "tag")
        _exact_str(node.stra, "string A")
        _exact_str(node.strb, "string B")
        _validate_tree(node.child, seen)
        node = node.next


def rebuilder(src, link, pool, events, counter):
    """Rebuild src's tree reusing pool nodes; return the new root."""
    _exact_obj(src, "src")
    if type(link) is bool or type(link) is float or (isinstance(link, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(link) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("link must be exact")
    _exact_list(pool, "pool")
    _exact_list(events, "events")
    _exact_list(counter, "counter")
    if len(counter) != 1:
        raise ValueError("counter must hold one count")
    _exact_int(counter[0], "counter value", 1 << 512, -(1 << 512))
    _validate_tree(src)
    if type(counter[0]) is not int or counter[0] < 0:
        raise ValueError("counter must be an exact count")
    node = _pop(pool)
    if node is None:
        node = Node("fresh%d" % counter[0])
        counter[0] += 1
        events.append(("alloc", node.label, 0x60))
        _build(node, src)
    else:
        _dispose(node, events)
        _build(node, src)
    node.tag = _exact(src.tag, "tag")
    node.link = link
    node.next = None
    node.child = None
    if src.child is not None:
        node.child = rebuilder(src.child, node, pool, events, counter)
    prev = node
    cur = src.next
    while cur is not None:
        sib = _pop(pool)
        if sib is None:
            sib = Node("fresh%d" % counter[0])
            counter[0] += 1
            events.append(("alloc", sib.label, 0x60))
            _build(sib, cur)
        else:
            _dispose(sib, events)
            _build(sib, cur)
        sib.tag = _exact(cur.tag, "tag")
        sib.link = prev
        sib.next = None
        sib.child = None
        prev.next = sib
        if cur.child is not None:
            sib.child = rebuilder(cur.child, sib, pool, events, counter)
        prev = sib
        cur = cur.next
    return node


def assign(dst, src, events):
    """Assign src's tree into dst, reusing dst's old nodes."""
    _exact_obj(dst, "dst")
    _exact_obj(src, "src")
    _exact_list(events, "events")
    _exact_tables()
    if dst is src:
        return
    # Count is a qword and the whole source tree is validated,
    # both before dst is cleared: a refused assign (bad count,
    # bad nested tag/string/label, cycle) leaves dst untouched.
    src_count = _exact(src.count, "count")
    _validate_tree(src.root)
    old_root = dst.root
    old_last = dst.slot20
    pool = [old_root, None]
    if old_root is None:
        pool = [None, None]
        dst.root = None
        dst.slot18 = HEADER
        dst.slot20 = HEADER
        dst.count = 0
        if src.root is not None:
            rebuilt = rebuilder(src.root, HEADER, pool, events, [0])
            last10 = rebuilt
            while last10.next is not None:
                last10 = last10.next
            last18 = rebuilt
            while last18.child is not None:
                last18 = last18.child
            dst.root = rebuilt
            dst.slot18 = last10
            dst.slot20 = last18
            dst.count = src_count
        return
    if isinstance(old_last, Node):
        pool[1] = old_last.next if old_last.next is not None else old_last
    else:
        pool[1] = None
    old_root.link = None
    dst.root = None
    dst.slot18 = HEADER
    dst.slot20 = HEADER
    dst.count = 0
    if src.root is not None:
        rebuilt = rebuilder(src.root, HEADER, pool, events, [0])
        last10 = rebuilt
        while last10.next is not None:
            last10 = last10.next
        last18 = rebuilt
        while last18.child is not None:
            last18 = last18.child
        dst.root = rebuilt
        dst.slot18 = last10
        dst.slot20 = last18
        dst.count = src_count
    node = pool[0]
    seen = set()
    while node is not None:
        nxt = node.next
        _teardown(node.child, events, seen)
        _dispose(node, events)
        events.append(("delete", node.label, 0x60))
        node = nxt
