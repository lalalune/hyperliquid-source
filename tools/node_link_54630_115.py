"""Python model of node #115 routine 0x5d54630 (RE-001 work item).

The routine appends a freshly allocated 0x48-byte node to the holder's
anchored list, after walking a five-deep handler chain to produce the
node's payload. The model follows the disassembly literally: every
conditional call, field write and link step below is a line in the
whole-function excerpt research/work-items/RE-001-node-link-54630-115/
main.txt. Mutex helpers are recorded by call shape only; their
internal bodies are not pinned here.

Arguments (System V): rdi = holder, esi = one byte stored at node
+0x40, edx = flag byte selecting the mutex entry helper.

Chain walk (holder +0x540 head, +0x20 next link, +0xc0 slot):
  node 0's slot is compared against the qword at 0x64ed3e8; each
  later node's slot is compared against the previous node's slot.
  The first node whose slot differs has its slot called; if all four
  compared slots match, the fifth node's slot is called
  unconditionally. The called handler receives (out_pair, node,
  aux_slot): it fills the two-element out pair and the aux slot.

After the produce call the out pair's second element is freed with
delete[] when non-null, and the aux value becomes node +0x30.

Mutex entry: flag != 0 calls 0x606ca40 on holder +0x700, flag == 0
calls 0x60d5390 on the same object. Only the flag's low byte is
tested (``mov %edx,%r12d`` at 0x5d5463d, ``test %r12b,%r12b`` at
0x5d54718 and 0x5d547b4), so a flag of 0x100 takes the flag-clear
arm on every path, including the release gate. If holder +0xc98
is zero the node
is destroyed through its vtable slot 0x20 (relocation value
0x5d54f30) and NULL is returned; on that path the flag != 0 case
first calls 0x60d52f0 (release), while the flag == 0 case destroys
directly with no release call. That asymmetry is literal.

Otherwise node +0x08 is: the return of the holder's slot-0x480
function when that slot differs from the qword at 0x64ed550;
[[holder +0x68] + 0x120] when holder +0x17b2 is zero; else
[[holder +0x68] + 0x108].

Node layout: +0x00 vptr 0x64c92d0, +0x10 = 1, +0x18 =
holder +0x11e0, +0x20 = [holder +0x11f8] (anchor tail), +0x28 =
holder +0x11e0, +0x30 = aux, +0x38 = -1, +0x40 = esi byte.
Splice (literal): [tail + 0x20] = node, [tail + 0x18] = node,
holder +0x1228 count += 1 (``addq`` at 0x5d547ac, wrapping at
64 bits). On success with flag != 0 the routine
calls 0x60d52f0 (release) and returns the node; with flag == 0 it
returns the node with no release call.
"""

VPTR = 0x64C92D0
NODE_SIZE = 0x48
CHAIN_HEAD_OFFSET = 0x540
MUTEX_OFFSET = 0x700
COUNT_OFFSET = 0x1228
GLOBAL_SLOT_ADDR = 0x64ED3E8
GLOBAL_SLOT480_ADDR = 0x64ED550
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
    _exact_int(CHAIN_HEAD_OFFSET, "chain head offset", 1 << 512, -(1 << 512))
    _exact_int(COUNT_OFFSET, "count offset", 1 << 512, -(1 << 512))
    _exact_int(GLOBAL_SLOT480_ADDR, "global slot480 addr", 1 << 512, -(1 << 512))
    _exact_int(GLOBAL_SLOT_ADDR, "global slot addr", 1 << 512, -(1 << 512))
    _exact_int(MASK64, "mask64", 1 << 512, -(1 << 512))
    _exact_int(MUTEX_OFFSET, "mutex offset", 1 << 512, -(1 << 512))
    _exact_int(NODE_SIZE, "node size", 1 << 512, -(1 << 512))
    _exact_int(VPTR, "vptr", 1 << 512, -(1 << 512))

def _exact(value, name):
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    _exact_str(name, "name")
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value


def _byte(value, name):
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    _exact_str(name, "name")
    return _exact(value, name) & 0xFF


def _qword(value, name):
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    _exact_str(name, "name")
    return _exact(value, name) & MASK64


class Node:
    """One list node. slot_id is the comparable +0xc0 function value;
    slot_fn is the opaque handler callable behind that value."""

    def __init__(self, slot_id=None, slot_fn=None, next_node=None):
        if slot_fn is not None:
            _exact_callable(slot_fn, "slot_fn")
        if next_node is not None:
            _exact_obj(next_node, "next_node")
        self.slot_id = slot_id
        self.slot_fn = slot_fn
        self.next = next_node
        self.vptr = None
        self.f10 = None
        self.f08 = None
        self.f18 = None
        self.f20 = None
        self.f28 = None
        self.f30 = None
        self.f38 = None
        self.f40 = None


class Holder:
    def __init__(self, chain_head, global_slot, c98_nonzero,
                 slot480_value, slot480_global, slot480_fn,
                 flag_17b2_zero, obj68_108, obj68_120,
                 anchor_addr, anchor_tail):
        _exact_obj(chain_head, "chain_head")
        _exact_bool(c98_nonzero, "c98_nonzero")
        if slot480_fn is not None:
            _exact_callable(slot480_fn, "slot480_fn")
        _exact_bool(flag_17b2_zero, "flag_17b2_zero")
        _exact_obj(anchor_tail, "anchor_tail")
        self.chain_head = chain_head
        self.global_slot = global_slot
        self.c98_nonzero = c98_nonzero
        self.slot480_value = slot480_value
        self.slot480_global = slot480_global
        self.slot480_fn = slot480_fn
        self.flag_17b2_zero = flag_17b2_zero
        self.obj68_108 = obj68_108
        self.obj68_120 = obj68_120
        self.anchor_addr = anchor_addr
        self.anchor_tail = anchor_tail
        self.count = 0
        self.mutex_calls = []
        self.freed = []
        self.destroyed = []


def _slot_eq(a, b):
    if type(a) is bool or type(a) is float or (isinstance(a, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(a) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("a must be exact")
    if type(b) is bool or type(b) is float or (isinstance(b, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(b) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("b must be exact")
    # Slot values are qwords at node +0xc0; opaque non-integer
    # stand-ins compare by identity/equality as before.
    if isinstance(a, bool) or isinstance(b, bool):
        raise ValueError("slot value must be an exact integer")
    if isinstance(a, int) and isinstance(b, int):
        return a & MASK64 == b & MASK64
    return a == b


def walk_chain(head, global_slot):
    """Return the chain node whose handler the routine calls."""
    _exact_obj(head, "head")
    if type(global_slot) is bool or type(global_slot) is float or (isinstance(global_slot, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(global_slot) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("global_slot must be exact")
    _exact_tables()
    node = head
    prev = global_slot
    for i in range(5):
        if i == 4 or not _slot_eq(node.slot_id, prev):
            return node
        prev = node.slot_id
        node = node.next
    raise AssertionError("chain shorter than five nodes")


def link_node(holder, byte_arg, flag):
    """Run the routine. Returns the new Node, or None on destroy."""
    _exact_obj(holder, "holder")
    _exact_tables()
    chain_node = walk_chain(holder.chain_head, holder.global_slot)
    out_pair = [None, None]
    aux = [None]
    chain_node.slot_fn(out_pair, chain_node, aux)
    if out_pair[1] is not None:
        holder.freed.append(out_pair[1])
    node = Node()
    node.vptr = VPTR
    node.f10 = 1
    flag = _byte(flag, "flag byte")
    if flag != 0:
        holder.mutex_calls.append(("acquire_606ca40", MUTEX_OFFSET))
    else:
        holder.mutex_calls.append(("entry_60d5390", MUTEX_OFFSET))
    if not holder.c98_nonzero:
        if flag != 0:
            holder.mutex_calls.append(("release_60d52f0", MUTEX_OFFSET))
        holder.destroyed.append(node)
        return None
    if not _slot_eq(holder.slot480_value, holder.slot480_global):
        node.f08 = holder.slot480_fn(holder)
    elif holder.flag_17b2_zero:
        node.f08 = holder.obj68_120
    else:
        node.f08 = holder.obj68_108
    tail = holder.anchor_tail
    # Anchor address is stored as a qword.
    if isinstance(holder.anchor_addr, bool):
        raise ValueError("anchor address must be an exact integer")
    anchor = holder.anchor_addr & MASK64 \
        if isinstance(holder.anchor_addr, int) \
        else holder.anchor_addr
    node.f18 = anchor
    node.f20 = tail
    node.f28 = anchor
    node.f30 = aux[0]
    node.f38 = -1
    node.f40 = _byte(byte_arg, "byte argument")
    tail.f20 = node
    tail.f18 = node
    holder.count = (_qword(holder.count, "holder count") + 1) & MASK64
    if flag != 0:
        holder.mutex_calls.append(("release_60d52f0", MUTEX_OFFSET))
    return node
