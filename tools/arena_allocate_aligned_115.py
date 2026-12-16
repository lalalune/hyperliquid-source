"""Node #115 arena aligned allocation (0x605d7b0) with its slow path (0x605d6c0).

Models, literally as written, the RocksDB-arena-shaped allocator pair found
in the node #115 binary:

* ``allocate_aligned(size, quantum, logger)`` -- window 0x605d7b0:
  when the gate field (+0x8d8) is set, the quantum is nonzero and the size
  is nonzero, the size is rounded up to a multiple of the quantum and a
  fresh block is requested from the grow callee (0x605d000).  A nonzero
  grow result is returned at once with no cursor update.  On a zero grow
  result the failure is reported (level 2, format
  "[%s:119] AllocateAligned fail to allocate huge TLB pages: %s", file
  "memory/arena.cc") and the window falls back to the bump path below.
  Otherwise -- gate clear, quantum zero, or size zero -- the bump path
  runs directly: the cursor (+0x8c8) is aligned up to 16 bytes, the
  aligned pointer is returned, and cursor/remaining (+0x8d0) advance by
  size plus the alignment padding.  If the remaining space cannot cover
  size plus padding, the window tail-jumps to the slow allocator with
  consume flag 1.

* ``slow_allocate(size, consume)`` -- window 0x605d6c0:
  if size exceeds (block hint at +0x810) >> 2, the big-path counter
  (+0x8b8) increments and the block callee (0x605d3c0) is tail-jumped
  with (object, size); its return is the result and no cursor fields
  are installed.  Otherwise the gate field (+0x8d8), when nonzero, is
  passed to the grow callee; a nonzero grow result installs the block,
  a zero grow result reloads the block hint and falls through to the
  block callee with (object, block hint).  Installation sets remaining
  (+0x8d0) to hint minus size; with consume set, cursor (+0x8c8) is
  block start plus size and end (+0x8c0) is block start plus hint;
  with consume clear, cursor is block start and end is block start
  plus remaining.  Both arms return the block start.

Callees 0x605d000 (grow/new block), 0x605d3c0 (block allocation),
0x5fceda0 (report), 0x61d1f30 (error-string construction),
__errno_location, sized operator delete and basic_string::_M_dispose
are by contract: they are injected as hooks, never reimplemented here.
The landing-pad behaviour is modelled too: if the error-string build
or the report raises, a constructed temporary string is disposed and
the exception propagates (the binary stub at 0x605d786 disposes the
string at rsp and resumes unwinding via _Unwind_Resume).
"""

ALIGNMENT = 16

# Native widths: size/quantum and every arena field are qwords
# (cmpq $0,0x8d8(%rdi) at 0x605d7d4, test %rdx/%rsi, mov 0x810/
# 0x8c8/0x8d0 qword loads, addq $1,0x8b8), so arithmetic wraps
# mod 2**64; the slow window's consume flag is read as one byte
# (mov %edx,%r13d then test %r13b,%r13b at 0x605d713).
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
    _exact_int(ALIGNMENT, "alignment", 1 << 512, -(1 << 512))
    _exact_int(MASK64, "mask64", 1 << 512, -(1 << 512))
    _exact_int(OFF_BIG_COUNTER, "off big counter", 1 << 512, -(1 << 512))
    _exact_int(OFF_BLOCK_HINT, "off block hint", 1 << 512, -(1 << 512))
    _exact_int(OFF_CURSOR, "off cursor", 1 << 512, -(1 << 512))
    _exact_int(OFF_END, "off end", 1 << 512, -(1 << 512))
    _exact_int(OFF_GATE, "off gate", 1 << 512, -(1 << 512))
    _exact_int(OFF_REMAINING, "off remaining", 1 << 512, -(1 << 512))
    _exact_str(REPORT_FILE, "report file")
    _exact_str(REPORT_FORMAT, "report format")
    _exact_int(REPORT_LEVEL, "report level", 1 << 512, -(1 << 512))

def _exact(value, name):
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    _exact_str(name, "name")
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value


def _u64(value, name="value"):
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    _exact_str(name, "name")
    return _exact(value, name) & MASK64


REPORT_FORMAT = "[%s:119] AllocateAligned fail to allocate huge TLB pages: %s"
REPORT_FILE = "memory/arena.cc"
REPORT_LEVEL = 2

# Field offsets within the arena object, as observed in the windows.
OFF_BLOCK_HINT = 0x810
OFF_BIG_COUNTER = 0x8B8
OFF_END = 0x8C0
OFF_CURSOR = 0x8C8
OFF_REMAINING = 0x8D0
OFF_GATE = 0x8D8


class TempString:
    """A temporary error string built from errno.

    ``data`` is the readable text, ``data_ptr`` the buffer address and
    ``aux`` the field at object +0x10.  ``is_sso`` marks the case where
    the data pointer equals the object's own +0x10 buffer, in which
    case the binary frees nothing after the report.
    """

    def __init__(self, data, data_ptr, aux, is_sso=False):
        _exact_str(data, "data")
        _exact_int(data_ptr, "data_ptr", 1 << 512, -(1 << 512))
        _exact_int(aux, "aux", 1 << 512, -(1 << 512))
        _exact_bool(is_sso, "is_sso")
        self.data = data
        self.data_ptr = data_ptr
        self.aux = aux
        self.is_sso = is_sso


class Hooks:
    """Callee hooks.  Tests inject fakes; production use never runs here."""

    def __init__(self, grow=None, new_block=None, report=None,
                 errno=None, build_string=None, dispose=None,
                 sized_delete=None):
        if grow is not None:
            if not callable(grow):
                raise ValueError("grow must be callable")
        if new_block is not None:
            if not callable(new_block):
                raise ValueError("new_block must be callable")
        if report is not None:
            if not callable(report):
                raise ValueError("report must be callable")
        if errno is not None:
            if not callable(errno):
                raise ValueError("errno must be callable")
        if build_string is not None:
            if not callable(build_string):
                raise ValueError("build_string must be callable")
        if dispose is not None:
            if not callable(dispose):
                raise ValueError("dispose must be callable")
        if sized_delete is not None:
            if not callable(sized_delete):
                raise ValueError("sized_delete must be callable")
        self.grow = grow
        self.new_block = new_block
        self.report = report
        self.errno = errno
        self.build_string = build_string
        self.dispose = dispose
        self.sized_delete = sized_delete


class Arena115:
    """The arena object state plus the two windows' behaviour."""

    def __init__(self, cursor=0, remaining=0, end=0, gate=0,
                 block_hint=0, big_counter=0, hooks=None):
        _exact_int(cursor, "cursor", 1 << 512, -(1 << 512))
        _exact_int(remaining, "remaining", 1 << 512, -(1 << 512))
        _exact_int(end, "end", 1 << 512, -(1 << 512))
        _exact_int(gate, "gate", 1 << 512, -(1 << 512))
        _exact_int(block_hint, "block_hint", 1 << 512, -(1 << 512))
        _exact_int(big_counter, "big_counter", 1 << 512, -(1 << 512))
        if hooks is not None:
            _exact_obj(hooks, "hooks")
        self.cursor = _u64(cursor)
        self.remaining = _u64(remaining)
        self.end = _u64(end)
        self.gate = _u64(gate)
        self.block_hint = _u64(block_hint)
        self.big_counter = _u64(big_counter)
        self.hooks = hooks if hooks is not None else Hooks()

    def allocate_aligned(self, size, quantum, logger):
        """Window 0x605d7b0: aligned allocation with huge-block first try."""
        _exact_int(size, "size", 1 << 512, -(1 << 512))
        if type(logger) is bool or type(logger) is float or (isinstance(logger, (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)) and type(logger) not in (str, bytes, bytearray, list, tuple, dict, set, frozenset, int)):
            raise ValueError("logger must be exact")
        _exact_tables()
        size = _u64(size, "size")
        if _u64(self.gate, "gate") == 0:
            return self._bump(size)
        quantum = _u64(quantum, "quantum")
        if quantum == 0 or size == 0:
            return self._bump(size)
        # div %rdi / imul %rdi,%rsi: the rounding wraps mod 2**64.
        rounded = _u64(((size - 1) // quantum + 1) * quantum)
        block = _u64(self.hooks.grow(self, rounded), "grow result")
        if block != 0:
            return block
        tmp = None
        try:
            tmp = self.hooks.build_string(self.hooks.errno())
            self.hooks.report(REPORT_LEVEL, logger, REPORT_FORMAT,
                              REPORT_FILE, tmp.data)
        except BaseException:
            if tmp is not None:
                self.hooks.dispose(tmp)
            raise
        if not tmp.is_sso:
            self.hooks.sized_delete(tmp.data_ptr, _u64(_u64(tmp.aux, "aux") + 1))
        return self._bump(size)

    def _bump(self, size):
        """The 16-byte-aligned bump path shared by both entry routes."""
        _exact_int(size, "size", 1 << 512, -(1 << 512))
        size = _u64(size)
        ptr = _u64(self.cursor)
        pad = (-ptr) % ALIGNMENT
        # lea 0x0(%rbp,%rcx,1),%rsi: size+pad wraps mod 2**64
        # before the unsigned remaining compare.
        needed = _u64(size + pad)
        remaining = _u64(self.remaining)
        if remaining < needed:
            return self.slow_allocate(size, consume=1)
        self.cursor = _u64(ptr + needed)
        self.remaining = _u64(remaining - needed)
        return _u64(ptr + pad)

    def slow_allocate(self, size, consume):
        """Window 0x605d6c0: block install, or the big-path tail jump."""
        _exact_int(size, "size", 1 << 512, -(1 << 512))
        _exact_int(consume, "consume", 1 << 512, -(1 << 512))
        size = _u64(size, "size")
        # test %r13b,%r13b at 0x605d713: only the low byte decides.
        consume = _exact(consume, "consume") & 0xFF
        block_hint = _u64(self.block_hint, "block hint")
        if size > (block_hint >> 2):
            self.big_counter = _u64(_u64(self.big_counter, "big counter") + 1)
            return _u64(self.hooks.new_block(self, size), "new block result")
        gate = _u64(self.gate, "gate")
        if gate != 0:
            block = _u64(self.hooks.grow(self, gate), "grow result")
            if block != 0:
                return self._install(block, gate, size, consume)
            # 0x605d745 reloads +0x810 after a failed grow. The saved
            # R12 value survives the new_block call at 0x605d701.
            block_hint = _u64(self.block_hint, "block hint")
        block = _u64(self.hooks.new_block(self, block_hint), "new block result")
        return self._install(block, block_hint, size, consume)

    def _install(self, block, hint, size, consume):
        _exact_int(block, "block", 1 << 512, -(1 << 512))
        _exact_int(hint, "hint", 1 << 512, -(1 << 512))
        _exact_int(size, "size", 1 << 512, -(1 << 512))
        _exact_int(consume, "consume", 1 << 512, -(1 << 512))
        block = _u64(block)
        hint = _u64(hint)
        size = _u64(size)
        self.remaining = _u64(hint - size)
        if consume & 0xFF:
            self.cursor = _u64(block + size)
            self.end = _u64(block + hint)
        else:
            self.cursor = block
            self.end = _u64(block + self.remaining)
        return block
