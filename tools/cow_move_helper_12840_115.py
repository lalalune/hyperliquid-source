"""Model of node #115 routine 0x5f12840: the copy-on-write
prepare's move helper.

The routine (FDE 0x5f12840..0x5f129a6, 358 bytes) is the callee
the merged drain-driver packet (RE-001-drain-driver-115) left by
contract only: in the copy-on-write prepare at 0x5f13f90 it is
called as move(new, outer + 0x18, inner) -- rdi is the freshly
allocated 0x50-byte object, rsi is a pointer stored verbatim,
rdx is the old (source) object -- and the packet recorded that
"the field-by-field contents moved by 0x5f12840 ... are unknown"
and that "the 0x5f12840/0x5f12320 list-move area was judged too
tangled to pin honestly in earlier cycles". This model pins the
routine's own instructions field by field.

Object layout (0x50 bytes), as written by the routine itself:

    +0x00  list-1 header _M_next      +0x08  list-1 header _M_prev
    +0x10  list-1 node count (qword)
    +0x18  list-2 header _M_next      +0x20  list-2 header _M_prev
    +0x28  list-2 node count (qword)
    +0x30  dword copied from the source object's +0x30
    +0x34  NEVER WRITTEN by this routine (see below)
    +0x38  qword copied from the source object's +0x38
    +0x40  dword reference count, set to 0 (the prepare's init
           callee at 0x5f12a00 then increments it; pinned by
           RE-001-refcount-increment-12a00-115)
    +0x48  the rsi argument, stored verbatim

List nodes are 0x18 bytes: +0x00 _M_next, +0x08 _M_prev,
+0x10 payload pointer. The payload's dword at payload +0x70 is
the per-payload reference count this routine increments.

What the routine does, in its own instruction order:

  1. Prologue field writes: both list headers are self-linked
     (empty), both counts are zeroed, the +0x30 dword and the
     +0x38 qword are copied from the source, the +0x40 count is
     zeroed, and rsi is stored at +0x48. The dword at +0x34 is
     not written on any path: whatever the allocator left there
     stays there.
  2. If the source is the destination itself (rdx == rdi), the
     routine returns at once after step 1. (The only file-wide
     caller passes a fresh allocation, so this is a guard the
     binary carries, not a case the caller can reach.)
  3. List 1: if the source list 1 is nonempty, the routine
     calls the list-copy helper 0x5f12320 (by contract, below)
     to deep-copy the source list 1 into the destination list 1,
     then walks the destination list 1 and increments the
     +0x70 dword of every node's payload by one (plain addl:
     wraps modulo 2**32, no lock prefix).
  4. List 2 carries a full reconciliation block as written:
       a. The routine walks the source list 2 and the
          destination list 2 in lockstep, overwriting each
          destination node's payload slot (+0x10) with the
          source node's payload.
       b. If the source runs out first, the destination's
          surplus nodes from the cursor on are destroyed one
          by one: the +0x28 count is decremented (subq, 64-bit)
          per node, the node is unlinked with
          std::list's _List_node_base::_M_unhook, and freed
          with operator delete(node, 0x18).
       c. If the destination runs out first, the routine calls
          the list-copy helper on the remaining source range,
          deep-copying the rest of the source list 2 onto the
          tail of the destination list 2.
       d. Finally the routine walks the whole destination
          list 2 and increments every node's payload +0x70
          dword by one, exactly as in step 3.
     Reachability, stated plainly: step 1 self-linked the
     destination list-2 header and the step-3 helper writes
     only list 1 of the destination, so the destination
     list-2 cursor read at the top of this step is always the
     header itself -- on the step-3 path because the reload
     at 0x5f128bd returns the just-written header, and on the
     skipped-step-3 path because the cursor starts at the
     header outright. The lockstep walk (a) therefore never
     executes its body and the destroy loop (b) never
     destroys a node: any nodes a caller might have linked
     into the destination list 2 beforehand are orphaned by
     step 1, neither overwritten, bumped, unlinked nor freed.
     What runs on every call is (c) over the whole source
     list 2, then (d). The model below keeps the as-written
     structure; the prologue writes make it take the same
     paths the binary takes.
  5. The routine returns void. Callee-saved registers are
     restored; the exception landing pad at 0x5f1299a (which
     jumps to the shared cleanup block at 0x5f127f6: raw
     operator delete of every node then in list 2, then of
     every node then in list 1, then _Unwind_Resume) is the
     only other way control leaves the body, and is not
     modelled here -- the model covers runs in which allocation
     succeeds, as in the packet's differential.

The list-copy helper 0x5f12320 is BY CONTRACT ONLY in this
packet: its body is not claimed. Its contract, read from its
call sites and its observable effect, is what list_copy_range
below implements: deep-copy the source node range
[src_first, src_header) -- for each source node, in order,
allocate a fresh 0x18-byte node, copy the source node's +0x10
payload qword into it, and append it to the destination list
whose header is dest_header; then add the number of copied
nodes to the qword at dest_base + 0x10. The source list is not
modified. At the two call sites in this routine dest_base ==
dest_header (the object base for list 1, object + 0x18 for
list 2), so the count that grows is that list's own count
field.

Memory interface: `mem` is a bytearray addressed by absolute
address minus MEM_BASE (MEM_BASE = 0 in the model's own
coordinate system; callers translate). `alloc` is an object
with alloc(size) -> address and free(address, size); the model
records frees through it but never reuses a freed address,
exactly as the differential harness's bump allocator behaves.
"""

NODE_SIZE = 0x18
PAYLOAD_COUNTER_OFFSET = 0x70

LIST1_HEADER = 0x00
LIST1_COUNT = 0x10
LIST2_HEADER = 0x18
LIST2_COUNT = 0x28
SCALAR_DWORD = 0x30
SCALAR_QWORD = 0x38
REFCOUNT = 0x40
STORED_POINTER = 0x48
OBJECT_SIZE = 0x50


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
    _exact_int(LIST1_COUNT, "list1 count", 1 << 512, -(1 << 512))
    _exact_int(LIST1_HEADER, "list1 header", 1 << 512, -(1 << 512))
    _exact_int(LIST2_COUNT, "list2 count", 1 << 512, -(1 << 512))
    _exact_int(LIST2_HEADER, "list2 header", 1 << 512, -(1 << 512))
    _exact_int(NODE_SIZE, "node size", 1 << 512, -(1 << 512))
    _exact_int(OBJECT_SIZE, "object size", 1 << 512, -(1 << 512))
    _exact_int(PAYLOAD_COUNTER_OFFSET, "payload counter offset", 1 << 512, -(1 << 512))
    _exact_int(REFCOUNT, "refcount", 1 << 512, -(1 << 512))
    _exact_int(SCALAR_DWORD, "scalar dword", 1 << 512, -(1 << 512))
    _exact_int(SCALAR_QWORD, "scalar qword", 1 << 512, -(1 << 512))
    _exact_int(STORED_POINTER, "stored pointer", 1 << 512, -(1 << 512))

def _addr(mem, addr, width, label="address"):
    if type(mem) not in (bytearray, memoryview):
        raise ValueError("mem must be an exact writable buffer")
    _exact_int(addr, "addr", 1 << 512, -(1 << 512))
    _exact_int(width, "width", 1 << 512, -(1 << 512))
    _exact_str(label, "label")
    # Addresses are qwords into the model memory: bool/float/wide
    # spellings never alias, negative spellings never wrap from
    # the end, and a truncated field at the end refuses instead
    # of zero-padding.
    if not isinstance(mem, (bytearray, memoryview)) or \
            (isinstance(mem, memoryview) and mem.readonly):
        raise ValueError("memory must be a writable bytes-like buffer")
    if type(addr) is not int or addr < 0 or addr + width > len(mem):
        raise ValueError("%s out of range: %r" % (label, addr))
    return addr


def _exact(value, name, mask=0xFFFFFFFFFFFFFFFF):
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    _exact_str(name, "name")
    _exact_int(mask, "mask", 1 << 512, -(1 << 512))
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value & mask


def _rd64(mem, addr):
    if type(mem) not in (bytearray, memoryview):
        raise ValueError("mem must be an exact writable buffer")
    _exact_int(addr, "addr", 1 << 512, -(1 << 512))
    addr = _addr(mem, addr, 8)
    return int.from_bytes(mem[addr:addr + 8], "little")


def _wr64(mem, addr, value):
    if type(mem) not in (bytearray, memoryview):
        raise ValueError("mem must be an exact writable buffer")
    _exact_int(addr, "addr", 1 << 512, -(1 << 512))
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    addr = _addr(mem, addr, 8)
    mem[addr:addr + 8] = _exact(value, "stored qword").to_bytes(
        8, "little")


def _rd32(mem, addr):
    if type(mem) not in (bytearray, memoryview):
        raise ValueError("mem must be an exact writable buffer")
    _exact_int(addr, "addr", 1 << 512, -(1 << 512))
    addr = _addr(mem, addr, 4)
    return int.from_bytes(mem[addr:addr + 4], "little")


def _wr32(mem, addr, value):
    if type(mem) not in (bytearray, memoryview):
        raise ValueError("mem must be an exact writable buffer")
    _exact_int(addr, "addr", 1 << 512, -(1 << 512))
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    addr = _addr(mem, addr, 4)
    mem[addr:addr + 4] = _exact(value, "stored dword",
                                0xFFFFFFFF).to_bytes(4, "little")


def _bump_payload(mem, payload):
    if type(mem) not in (bytearray, memoryview):
        raise ValueError("mem must be an exact writable buffer")
    _exact_int(payload, "payload", 1 << 512, -(1 << 512))
    _wr32(mem, payload + PAYLOAD_COUNTER_OFFSET,
          (_rd32(mem, payload + PAYLOAD_COUNTER_OFFSET) + 1) & 0xFFFFFFFF)


def list_unhook(mem, node):
    """The _List_node_base::_M_unhook contract: splice the node
    out of its circular list by joining its neighbours. The
    node's own +0x00/+0x08 fields are left as they were."""
    if type(mem) not in (bytearray, memoryview):
        raise ValueError("mem must be an exact writable buffer")
    _exact_int(node, "node", 1 << 512, -(1 << 512))
    node = _addr(mem, node, 0x10, "node")
    nxt = _rd64(mem, node)
    prv = _rd64(mem, node + 8)
    # Validate both splice endpoints before the first write, so a
    # corrupt neighbour cannot leave a half-spliced list.
    _addr(mem, prv, 8, "prev next")
    _addr(mem, nxt + 8, 8, "next prev")
    _wr64(mem, prv, nxt)
    _wr64(mem, nxt + 8, prv)


def list_copy_range(mem, dest_base, dest_header, src_first, src_header,
                    alloc):
    """Model of the by-contract list-copy helper 0x5f12320:
    deep-copy the source range [src_first, src_header) onto the
    tail of the destination list headed at dest_header, and add
    the copied count to the qword at dest_base + 0x10."""
    if type(mem) not in (bytearray, memoryview):
        raise ValueError("mem must be an exact writable buffer")
    _exact_int(dest_base, "dest_base", 1 << 512, -(1 << 512))
    _exact_int(dest_header, "dest_header", 1 << 512, -(1 << 512))
    _exact_int(src_first, "src_first", 1 << 512, -(1 << 512))
    _exact_int(src_header, "src_header", 1 << 512, -(1 << 512))
    _exact_obj(alloc, "alloc")
    dest_base = _addr(mem, dest_base, 0x18, "dest base")
    dest_header = _addr(mem, dest_header, 0x10, "dest header")
    src_header = _addr(mem, src_header, 0x10, "source header")
    # src_first exact-checks before the empty-range comparison,
    # so True/1.0 cannot alias the header and no-op the copy.
    if type(src_first) is not int:
        raise ValueError("source first must be an exact address")
    if src_first == src_header:
        return  # empty range: no source field is read
    src_first = _addr(mem, src_first, 0x18, "source first")
    # Pre-validate the whole source chain and the dest tail before
    # allocating, so a corrupt mid-list node refuses with no
    # allocator side effects.
    src_nodes = []
    seen = set()
    node = src_first
    while node != src_header:
        node = _addr(mem, node, 0x18, "source node")
        if node in seen:
            raise ValueError("source list cycle")
        seen.add(node)
        src_nodes.append(node)
        node = _rd64(mem, node)
    tail = _rd64(mem, dest_header + 8)
    _addr(mem, tail, 8, "dest tail next")
    fresh_nodes = []
    for node in src_nodes:
        fresh = _addr(mem, alloc.alloc(NODE_SIZE), NODE_SIZE,
                      "allocated node")
        _wr64(mem, fresh + 0x10, _rd64(mem, node + 0x10))
        fresh_nodes.append(fresh)
    for i in range(len(fresh_nodes) - 1):
        _wr64(mem, fresh_nodes[i], fresh_nodes[i + 1])
        _wr64(mem, fresh_nodes[i + 1] + 8, fresh_nodes[i])
    _wr64(mem, fresh_nodes[0] + 8, tail)
    _wr64(mem, tail, fresh_nodes[0])
    _wr64(mem, fresh_nodes[-1], dest_header)
    _wr64(mem, dest_header + 8, fresh_nodes[-1])
    _wr64(mem, dest_base + 0x10,
          _rd64(mem, dest_base + 0x10) + len(fresh_nodes))


def _bump_list(mem, header):
    if type(mem) not in (bytearray, memoryview):
        raise ValueError("mem must be an exact writable buffer")
    _exact_int(header, "header", 1 << 512, -(1 << 512))
    node = _rd64(mem, header)
    while node != header:
        payload = _rd64(mem, node + 0x10)
        node = _rd64(mem, node)
        _bump_payload(mem, payload)


def cow_move_helper(mem, this, refs, old, alloc):
    """Run the move helper 0x5f12840 against the model memory.

    `this` is the destination object (rdi), `refs` the stored
    pointer argument (rsi), `old` the source object (rdx).
    Effects are written into `mem`; allocations and frees go
    through `alloc`. Only non-throwing runs are modelled.
    """
    if type(mem) not in (bytearray, memoryview):
        raise ValueError("mem must be an exact writable buffer")
    _exact_int(this, "this", 1 << 512, -(1 << 512))
    _exact_int(refs, "refs", 1 << 512, -(1 << 512))
    _exact_int(old, "old", 1 << 512, -(1 << 512))
    _exact_obj(alloc, "alloc")
    _exact_tables()
    # Pointer arguments are qwords, validated before the first
    # prologue store so a refused spelling writes nothing.
    this = _addr(mem, this, OBJECT_SIZE, "this")
    old = _addr(mem, old, OBJECT_SIZE, "old")
    refs = _exact(refs, "stored pointer")
    # Step 1: prologue field writes, in instruction order.
    _wr64(mem, this + 0x00, this)
    _wr64(mem, this + 0x08, this)
    _wr64(mem, this + LIST1_COUNT, 0)
    _wr32(mem, this + SCALAR_DWORD, _rd32(mem, old + SCALAR_DWORD))
    _wr64(mem, this + LIST2_COUNT, 0)
    _wr64(mem, this + SCALAR_QWORD, _rd64(mem, old + SCALAR_QWORD))
    _wr32(mem, this + REFCOUNT, 0)
    _wr64(mem, this + STORED_POINTER, refs)
    header2 = this + LIST2_HEADER
    _wr64(mem, this + LIST2_HEADER, header2)
    _wr64(mem, this + LIST2_HEADER + 8, header2)

    # Step 2: self-copy guard.
    if old == this:
        return

    # Step 3: list 1. The destination cursor for step 4 starts
    # at the destination list-2 first node when this step ran,
    # and at the list-2 header itself when it was skipped.
    if _rd64(mem, old + LIST1_HEADER) != old:
        list_copy_range(mem, this, this, _rd64(mem, old + LIST1_HEADER),
                        old, alloc)
        _bump_list(mem, this + LIST1_HEADER)
        cursor_this = _rd64(mem, this + LIST2_HEADER)
    else:
        cursor_this = header2

    # Step 4: list 2 reconciliation.
    src_header = old + LIST2_HEADER
    src_node = _rd64(mem, old + LIST2_HEADER)
    dst_node = cursor_this
    if src_node != src_header and cursor_this != header2:
        # Lockstep payload overwrite (step 4a).
        while True:
            payload = _rd64(mem, src_node + 0x10)
            src_node = _rd64(mem, src_node)
            _wr64(mem, dst_node + 0x10, payload)
            dst_node = _rd64(mem, dst_node)
            if dst_node == header2:
                break
            if src_node == src_header:
                break
    if src_node == src_header:
        # Step 4b: destroy the destination's surplus tail.
        node = dst_node
        while node != header2:
            nxt = _rd64(mem, node)
            _wr64(mem, this + LIST2_COUNT,
                  (_rd64(mem, this + LIST2_COUNT) - 1)
                  & 0xFFFFFFFFFFFFFFFF)
            list_unhook(mem, node)
            alloc.free(node, NODE_SIZE)
            node = nxt
    else:
        # Step 4c: deep-copy the remaining source range.
        list_copy_range(mem, header2, header2, src_node, src_header,
                        alloc)
    # Step 4d: bump every payload now in the destination list 2.
    _bump_list(mem, this + LIST2_HEADER)
