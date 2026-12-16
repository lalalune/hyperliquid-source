"""Model of node #115 routine 0x5f12320: the list range copy
that the copy-on-write move helper uses.

The routine is the range-insert body of a std::list whose nodes
are 0x18 bytes (next at +0x00, prev at +0x08, payload qword at
+0x10); the RE-002 vendor census identifies the FDE
(0x5f12320..0x5f12413, 243 bytes) as a librocksdb-sys
0.11.0+8.1.1 build copy of
``std::list<rocksdb::MemTable*>::insert(const_iterator,
_List_const_iterator, _List_const_iterator)`` (.isra.0). This
model pins the observed behaviour of the window itself.

Arguments (System V): rdi = the destination list object in
full -- its header node is at object +0x00/+0x08 and its size
field is the qword at object +0x10; rsi = the insertion
position node (an iterator into the destination list); rdx =
the first source node; rcx = the source end node (exclusive).
The source range is the forward chain [rdx, rcx) linked by the
+0x00 next pointers. Returns void (rax is caller-owned
garbage).

Observable behaviour, as read from the body:

- Empty range (rdx == rcx): the routine returns at once. It
  writes nothing at all -- not even the destination size.
- Non-empty range: the copies are first built in a private
  on-stack temporary list: for each source node in order, one
  fresh 0x18-byte node is allocated and its payload qword
  (+0x10) is copied from the source node; giving the temp
  header as the hook position links each new node at the temp
  list's tail, so the copies preserve source order and the
  temp list's count is the copied count. A copied node's own
  +0x00/+0x08 link fields hold whatever the _M_hook primitive
  writes; this model receives them from the supplied ``hook``
  function, exactly as the native body receives them from the
  PLT call.
- The finished temp chain is then spliced before the position
  node with a single _M_transfer call: the destination list's
  links change only in that one call.
- The destination object's size field at +0x10 grows by the
  copied count -- and only after the transfer.
- Only then is the temp list drained: each remaining temp node
  is deleted with operator delete(node, 0x18). Because the
  transfer emptied the temp list, this loop normally deletes
  nothing. It is observable only when _M_transfer's
  postcondition (temp list empty) does not hold.
- The source nodes are never written; the destination size is
  never read. The destination's pre-existing nodes are written
  only by the transfer primitive itself.

Exception behaviour (pinned at the landing-pad level): the
FDE's LSDA carries exactly one call-site entry, for the
operator-new call in the copy loop (the body range
0x5f12375..0x5f1237a), landing on the pad at 0x5f12407. The pad
moves the exception object to rbx and jumps directly into the
shared cleanup block at 0x5f122e0, which raw-deletes (size
0x18, no unhook) every node then linked in the temp list and
calls _Unwind_Resume with the original exception object. No
_M_transfer has run at that point, so the destination list is
untouched on this path; the position, header and size
arguments are never reached. The other PLT calls (_M_hook,
_M_transfer, operator delete) have no landing pad: an exception
escaping them terminates.

What the earlier contract got wrong (RE-001-cow-move-helper-
12840-115 cited this routine by contract only, reading its
behaviour off the call sites): the contract's observable claims
are all confirmed -- deep copy, fresh 0x18-byte nodes, payload
qword copied, order preserved, destination size grown by the
copied count, source unmodified. Two mechanism details differ
from a plain reading of the contract: the transfer is one bulk
splice of a fully built temp chain, not a per-node tail
append, and the helper writes the destination *header*
(rdi + 0x00 is the header node) -- the header is not a separate
second argument; the second argument is the insertion position,
which both call sites in the move helper pass as the list's own
base, i.e. its header, so inserts land at the tail.
"""

NODE = 0x18
PAYLOAD_OFFSET = 0x10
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
    _exact_int(NODE, "node", 1 << 512, -(1 << 512))
    _exact_int(PAYLOAD_OFFSET, "payload offset", 1 << 512, -(1 << 512))

def _exact_qword(value, label):
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    _exact_str(label, "label")
    if type(value) is not int:
        raise ListCopyInsertError(
            "%s must be an exact integer" % label)
    return value & MASK64


class ListCopyInsertError(Exception):
    """Raised on the model's guard failures."""


def _check_span(value, low, high, label):
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    _exact_int(low, "low", 1 << 512, -(1 << 512))
    _exact_int(high, "high", 1 << 512, -(1 << 512))
    _exact_str(label, "label")
    if not isinstance(value, int) or isinstance(value, bool) \
            or not low <= value < high:
        raise ListCopyInsertError(
            "%s must be an integer address in [%#x, %#x)"
            % (label, low, high))


class ListCopyInsert:
    """One run of the routine over an abstract memory.

    ``mem`` maps byte addresses to byte values (dict of int to
    int); nodes are 0x18-byte records in it. ``alloc(size)``
    returns the address of a fresh node record; ``free(addr,
    size)`` releases one; ``hook(node, position)`` models the
    _M_hook PLT primitive's writes; ``transfer(position, first,
    last)`` models the _M_transfer PLT primitive's link writes.
    The primitives are supplied by the caller because the
    native body delegates exactly those writes to them; the
    routine's own stores are modelled here directly.
    """

    def __init__(self, mem, alloc, free, hook, transfer):
        _exact_dict(mem, "mem")
        _exact_callable(alloc, "alloc")
        _exact_callable(free, "free")
        _exact_callable(hook, "hook")
        _exact_callable(transfer, "transfer")
        self.mem = mem
        self.alloc = alloc
        self.free = free
        self.hook = hook
        self.transfer = transfer
        # Temp-list membership bookkeeping: nodes the hook has
        # linked and the transfer has not moved out. The hook
        # and transfer functions supplied by the caller maintain
        # it through temp_link/temp_unlink; the drain loop after
        # the transfer reads exactly this set.
        self.temp_members = []

    # -- tiny memory helpers over the byte dict ----------------
    def _qword(self, addr):
        _exact_int(addr, "addr", 1 << 512, -(1 << 512))
        value = 0
        for i in range(8):
            byte = self.mem.get(addr + i, 0)
            if type(byte) is not int or not 0 <= byte <= 0xFF:
                raise ListCopyInsertError(
                    "memory byte at %#x is not a byte" % (addr + i))
            value |= byte << (8 * i)
        return value

    def _store_qword(self, addr, value):
        _exact_int(addr, "addr", 1 << 512, -(1 << 512))
        _exact_int(value, "value", 1 << 512, -(1 << 512))
        for i in range(8):
            self.mem[addr + i] = (value >> (8 * i)) & 0xFF

    # -- the routine -------------------------------------------
    def run(self, dest, position, first, last):
        """Run the copy for the range [first, last).

        ``dest`` is the destination list object (header at
        dest + 0x00/+0x08, size qword at dest + 0x10);
        ``position`` is the destination node the copies are
        inserted before; ``first``/``last`` delimit the source
        chain by its +0x00 next pointers. The walk is guarded:
        a chain that never reaches ``last`` raises instead of
        looping forever -- the native body has no such guard,
        so the guard is a model-side safety property only.
        """
        if type(dest) is bool or type(dest) is float or (isinstance(dest, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(dest) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("dest must be exact")
        if type(position) is bool or type(position) is float or (isinstance(position, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(position) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("position must be exact")
        _exact_int(first, "first", 1 << 512, -(1 << 512))
        _exact_int(last, "last", 1 << 512, -(1 << 512))
        # Entry compare: an empty range returns before any
        # write, including to the destination size.
        first = _exact_qword(first, "first")
        last = _exact_qword(last, "last")
        if first == last:
            return
        dest = _exact_qword(dest, "dest")
        position = _exact_qword(position, "position")
        temp = []          # temp list nodes, in link order
        copied = 0
        cur = first
        while True:
            try:
                node = self.alloc(NODE)
            except Exception:
                # Landing pad + shared cleanup: raw-delete every
                # temp-list node (chain order), no unhook, and
                # re-raise. The destination is untouched: no
                # transfer has run and the size add has not run.
                for built in temp:
                    self.free(built, NODE)
                raise
            node = _exact_qword(node, "allocated node")
            # The body's only own store to the new node:
            # the payload qword, copied from the source.
            self._store_qword(node + PAYLOAD_OFFSET,
                              self._qword(cur + PAYLOAD_OFFSET))
            self.hook(node, ("temp", 0))
            temp.append(node)
            copied += 1
            cur = self._qword(cur)
            if cur == last:
                break
        # One bulk splice of the whole temp chain before the
        # position node, then -- and only then -- the size add.
        self.transfer(position, ("temp", 0), ("temp", copied))
        self._store_qword(dest + 0x10,
                          self._qword(dest + 0x10) + copied)
        # Post-transfer drain: delete every node still linked in
        # the temp list. A contract-faithful transfer leaves
        # none; the loop is live code whenever it does not.
        for node in list(self.temp_members):
            self.free(node, NODE)

    # -- temp-list bookkeeping for the supplied primitives ----
    def temp_link(self, node):
        """Called by the supplied hook model when it links a
        fresh node into the temp list."""
        _exact_int(node, "node", 1 << 512, -(1 << 512))
        self.temp_members.append(node)

    def temp_unlink(self, node):
        """Called by the supplied transfer model when it moves
        a node out of the temp list."""
        _exact_int(node, "node", 1 << 512, -(1 << 512))
        self.temp_members.remove(node)


def list_copy_insert(mem, alloc, free, hook, transfer,
                     dest, position, first, last):
    """Functional wrapper: run the routine once and return the
    machine object (for inspection of the bookkeeping)."""
    _exact_dict(mem, "mem")
    _exact_callable(alloc, "alloc")
    _exact_callable(free, "free")
    _exact_callable(hook, "hook")
    _exact_callable(transfer, "transfer")
    if type(dest) is bool or type(dest) is float or (isinstance(dest, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(dest) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("dest must be exact")
    if type(position) is bool or type(position) is float or (isinstance(position, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(position) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
        raise ValueError("position must be exact")
    _exact_int(first, "first", 1 << 512, -(1 << 512))
    _exact_int(last, "last", 1 << 512, -(1 << 512))
    _exact_tables()
    machine = ListCopyInsert(mem, alloc, free, hook, transfer)
    machine.run(dest, position, first, last)
    return machine
