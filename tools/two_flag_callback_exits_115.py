"""Python model of node #115's two callback exits 0x606a170 and
0x606a650 -- the two callees the merged packet
RE-001-two-flag-lazy-init-115 reached only "by contract".

Implements the semantics pinned by
research/work-items/RE-001-two-flag-callback-exits-115:

- ``free_mem_with_cache`` (0x606a170) is the callback's
  [object + 0x20] != 0 arm target: it subtracts the amount from a
  running total under a mutex, then walks a chain of up to five
  cache objects, at each level either deferring to that object's
  own flavour of the +0x10 virtual when it differs from the
  previous level's, or locking the object's mutex and descending.
- ``maybe_end_write_stall`` (0x606a650) is the callback's tail-jump
  target on every path: gated on a flag byte and on the total being
  below a limit, it clears a second flag under a mutex, notifies
  every element of an embedded intrusive list, then detaches the
  whole list and frees only the 0x18-byte list nodes.

State is a flat byte-addressed ``Mem`` so the model can be compared
byte-for-byte with an emulator run of the real code. Callees the
binary reaches through function pointers or PLT entries are
injected callables / configuration, mirroring how the packet pins
them:

- ``lock_fail``: {mutex_address: errno} -- the return value the
  pthread_mutex_lock PLT call produces for that mutex (0 = locked).
  A nonzero value makes the body call __throw_system_error(errno)
  at once; the model raises :class:`ThrowSystemError` after logging
  the unwind unlocks the LSDA assigns to that call site.
- ``chain_call`` / ``notify_call`` / ``direct_call``: stand-ins for
  the virtual and direct callees. They may raise
  :class:`CalleeThrow` to model a throwing callee; the model then
  logs the landing-pad unlock sequence and re-raises.

The event log records, in order: ('lock', addr, rc),
('unlock', addr), ('vcall', fn, obj, total) for the 0x606a170 chain
calls, ('vcall1', fn, elem) for the 0x606a650 unknown-flavour
notify, ('ncall', target, arg) for the three known-flavour notify
calls, ('delete_array', ptr) for operator delete[], ('delete',
ptr, size) for operator delete(ptr, size), and ('throw', errno)
when __throw_system_error is entered. Memory writes themselves are
not logged; they are compared through the final memory image.

Model-side conventions (not binary behaviour, stated explicitly):
the 0x18-byte out struct the chain virtual writes through is
zero-initialised here; in the binary it is uninitialised stack.
The two flavour sentinels are the runtime values of the qwords at
0x64ece40 and 0x64ed568 after their R_X86_64_RELATIVE relocations
(addends 0x5d8aee0 and 0x5d48820, pinned in the packet's
relocations.txt).
"""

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
    _exact_int(KNOWN_CHAIN_FN, "known chain fn", 1 << 512, -(1 << 512))
    _exact_int(KNOWN_NOTIFY_FN, "known notify fn", 1 << 512, -(1 << 512))
    _exact_int(MASK64, "mask64", 1 << 512, -(1 << 512))
    _exact_int(NODE_SIZE, "node size", 1 << 512, -(1 << 512))
    _exact_tuple(NOTIFY_CALLS, "notify calls")
    _exact_pinned(NOTIFY_CALLS, "notify calls")

def _exact(value, name, mask=(1 << 64) - 1):
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    _exact_str(name, "name")
    _exact_int(mask, "mask", 1 << 512, -(1 << 512))
    # A native field read exactly: bool/float spellings never
    # alias, wide values wrap to the field width.
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value & mask


KNOWN_CHAIN_FN = 0x5D8AEE0    # runtime value of qword at 0x64ece40
KNOWN_NOTIFY_FN = 0x5D48820   # runtime value of qword at 0x64ed568
NOTIFY_CALLS = (0x60D5230, 0x60D52F0, 0x60D5700)
NODE_SIZE = 0x18


class ThrowSystemError(Exception):
    """__throw_system_error(errno) was entered; carries the code."""

    def __init__(self, code):
        if type(code) is bool or type(code) is float or (isinstance(code, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(code) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("code must be exact")
        code = _exact(code, "errno", 0xFFFFFFFF)
        if code >= (1 << 31):
            code -= 1 << 32
        super().__init__("system error %d" % code)
        self.code = code


class CalleeThrow(Exception):
    """An injected callee raised; the frame unwinds via its LSDA."""


class Mem:
    """Flat byte-addressed memory over [base, base + size)."""

    def __init__(self, base, size):
        _exact_int(base, "base", 1 << 512, -(1 << 512))
        _exact_int(size, "size", 1 << 512, -(1 << 512))
        self.base = _exact(base, "memory base")
        if type(size) is not int or size < 0:
            raise ValueError("memory size must be an exact count")
        self.buf = bytearray(size)

    def _i(self, addr, n):
        _exact_int(addr, "addr", 1 << 512, -(1 << 512))
        _exact_int(n, "n", 1 << 512, -(1 << 512))
        addr = _exact(addr, "address")
        i = addr - self.base
        if i < 0 or i + n > len(self.buf):
            raise IndexError("address out of range: %#x" % addr)
        return i

    def q(self, addr):
        _exact_int(addr, "addr", 1 << 512, -(1 << 512))
        i = self._i(addr, 8)
        return int.from_bytes(self.buf[i:i + 8], "little")

    def setq(self, addr, value):
        _exact_int(addr, "addr", 1 << 512, -(1 << 512))
        _exact_int(value, "value", 1 << 512, -(1 << 512))
        value = _exact(value, "stored qword")
        i = self._i(addr, 8)
        self.buf[i:i + 8] = value.to_bytes(8, "little")

    def byte(self, addr):
        _exact_int(addr, "addr", 1 << 512, -(1 << 512))
        return self.buf[self._i(addr, 1)]

    def setbyte(self, addr, value):
        _exact_int(addr, "addr", 1 << 512, -(1 << 512))
        _exact_int(value, "value", 1 << 512, -(1 << 512))
        self.buf[self._i(addr, 1)] = _exact(value, "stored byte", 0xFF)

    def dword(self, addr):
        _exact_int(addr, "addr", 1 << 512, -(1 << 512))
        i = self._i(addr, 4)
        return int.from_bytes(self.buf[i:i + 4], "little")

    def setdword(self, addr, value):
        _exact_int(addr, "addr", 1 << 512, -(1 << 512))
        _exact_int(value, "value", 1 << 512, -(1 << 512))
        value = _exact(value, "stored dword", 0xFFFFFFFF)
        i = self._i(addr, 4)
        self.buf[i:i + 4] = value.to_bytes(4, "little")


def _lock(log, lock_fail, addr):
    _exact_list(log, "log")
    _exact_dict(lock_fail, "lock_fail")
    _exact_int(addr, "addr", 1 << 512, -(1 << 512))
    addr = _exact(addr, "mutex address")
    rc = _exact(lock_fail.get(addr, 0), "lock errno", 0xFFFFFFFF)
    if rc >= (1 << 31):
        rc -= 1 << 32
    log.append(("lock", addr, rc))
    return rc


def _unwind(log, held, outer_mutex):
    """Landing-pad unlock sequence: held sub-mutexes in reverse
    acquisition order, then the outer mutex."""
    _exact_list(log, "log")
    if type(held) not in (list, tuple):
        raise ValueError("held must be an exact list or tuple")
    _exact_int(outer_mutex, "outer_mutex", 1 << 512, -(1 << 512))
    for addr in reversed(held):
        log.append(("unlock", addr))
    log.append(("unlock", outer_mutex))


def free_mem_with_cache(mem, log, this, size, lock_fail=None,
                        chain_call=None):
    """0x606a170(this, size): subtract size from [this + 0x10] and
    propagate the new total down the cache chain. Returns the new
    total. Raises ThrowSystemError on a mutex failure and re-raises
    CalleeThrow from a chain callee, in both cases after logging
    the unlock sequence the LSDA assigns to the failing call site
    (the this-mutex's own failure has no landing pad: no unlocks).
    """
    _exact_obj(mem, "mem")
    _exact_list(log, "log")
    _exact_int(this, "this", 1 << 512, -(1 << 512))
    _exact_int(size, "size", 1 << 512, -(1 << 512))
    if lock_fail is not None:
        _exact_dict(lock_fail, "lock_fail")
    if chain_call is not None:
        _exact_callable(chain_call, "chain_call")
    _exact_tables()
    # this/size are qwords, validated before the outer lock.
    this = _exact(this, "this")
    size = _exact(size, "size")
    lock_fail = lock_fail or {}
    if chain_call is None:
        def chain_call(fn, out, obj, total):
            return None
    outer = this + 0x30
    rc = _lock(log, lock_fail, outer)
    if rc != 0:
        log.append(("throw", rc))
        raise ThrowSystemError(rc)
    total = (mem.q(this + 0x10) - size) & MASK64
    mem.setq(this + 0x10, total)
    out = Mem(0, 0x18)
    held = []
    obj = mem.q(this + 0x20)
    fn = mem.q(mem.q(obj) + 0x10)
    expect = KNOWN_CHAIN_FN
    try:
        depth = 1
        while True:
            if fn != expect:
                log.append(("vcall", fn, obj, total))
                chain_call(fn, out, obj, total)
                break
            rc = _lock(log, lock_fail, obj + 0x18)
            if rc != 0:
                log.append(("throw", rc))
                _unwind(log, held, outer)
                raise ThrowSystemError(rc)
            held.append(obj + 0x18)
            if depth == 4:
                last = mem.q(obj + 0x40)
                fn5 = mem.q(mem.q(last) + 0x10)
                log.append(("vcall", fn5, last, total))
                chain_call(fn5, out, last, total)
                break
            expect = fn
            obj = mem.q(obj + 0x40)
            fn = mem.q(mem.q(obj) + 0x10)
            depth += 1
    except CalleeThrow:
        _unwind(log, held, outer)
        raise
    for addr in reversed(held):
        log.append(("unlock", addr))
    if out.q(0x08) != 0:
        log.append(("delete_array", out.q(0x08)))
    log.append(("unlock", outer))  # tail jump to pthread_mutex_unlock
    return total


def maybe_end_write_stall(mem, log, this, local_head, lock_fail=None,
                          notify_call=None, direct_call=None):
    """0x606a650(this): maybe notify the embedded list and drain it.

    ``local_head`` is the address of the body's stack-local list
    head; it is observable only through the write of that address
    into the last detached node's +0x08 field during the splice.
    Returns 'gated_flag', 'gated_total', 'idle' or 'drained'.
    Raises ThrowSystemError on a mutex failure (the landing pad
    frees only the still-empty local list: no log events) and
    re-raises CalleeThrow after logging the pad's mutex unlock.
    """
    _exact_obj(mem, "mem")
    _exact_list(log, "log")
    _exact_int(this, "this", 1 << 512, -(1 << 512))
    _exact_int(local_head, "local_head", 1 << 512, -(1 << 512))
    if lock_fail is not None:
        _exact_dict(lock_fail, "lock_fail")
    if notify_call is not None:
        _exact_callable(notify_call, "notify_call")
    if direct_call is not None:
        _exact_callable(direct_call, "direct_call")
    _exact_tables()
    this = _exact(this, "this")
    local_head = _exact(local_head, "local head")
    lock_fail = lock_fail or {}
    if notify_call is None:
        def notify_call(fn, elem):
            return None
    if direct_call is None:
        def direct_call(target, arg):
            return None
    if mem.byte(this + 0x98) == 0:
        return "gated_flag"
    if mem.q(this + 0x10) >= mem.q(this + 0x00):
        return "gated_total"
    mutex = this + 0x70
    rc = _lock(log, lock_fail, mutex)
    if rc != 0:
        log.append(("throw", rc))
        raise ThrowSystemError(rc)
    if mem.byte(this + 0x99) == 0:
        log.append(("unlock", mutex))
        return "idle"
    mem.setbyte(this + 0x99, 0)
    sentinel = this + 0x58
    node = mem.q(sentinel)
    try:
        while node != sentinel:
            elem = mem.q(node + 0x10)
            fn = mem.q(mem.q(elem) + 0x18)
            if fn == KNOWN_NOTIFY_FN:
                log.append(("ncall", NOTIFY_CALLS[0], elem + 0x08))
                direct_call(NOTIFY_CALLS[0], elem + 0x08)
                mem.setdword(elem + 0x68, 1)
                log.append(("ncall", NOTIFY_CALLS[1], elem + 0x08))
                direct_call(NOTIFY_CALLS[1], elem + 0x08)
                log.append(("ncall", NOTIFY_CALLS[2], elem + 0x30))
                direct_call(NOTIFY_CALLS[2], elem + 0x30)
            else:
                log.append(("vcall1", fn, elem))
                notify_call(fn, elem)
            node = mem.q(node)
    except CalleeThrow:
        log.append(("unlock", mutex))
        raise
    first = mem.q(sentinel)
    nodes = []
    if first != sentinel:
        node = first
        while True:
            nodes.append(node)
            nxt = mem.q(node)
            if nxt == sentinel:
                break
            node = nxt
        last = mem.q(this + 0x60)
        mem.setq(last, local_head)        # last node's next
        mem.setq(first + 0x08, local_head)  # first node's prev
        mem.setq(sentinel, sentinel)
        mem.setq(this + 0x60, sentinel)
        mem.setq(this + 0x68, 0)
    log.append(("unlock", mutex))
    for node in nodes:
        log.append(("delete", node, NODE_SIZE))
    return "drained"
