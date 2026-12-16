"""Model for the node #115 memtable iterator step-and-fill 0x5f08790
(RE-014 validation).

Every rule below is pinned to the verbatim disassembly in
research/work-items/RE-014-memtable-iterator-step-fill-115/. The
reader (0x5f07670), the report routine (0x5fceda0), the known step
(0x5f08600) and the varint decoder (0x61bd4f0) are taken by contract
— their call sites, arguments and return handling are pinned, while
their internals are not claimed here. The dispatch, predicate gate,
fill gate, reader install/report rule, provider gate and
length-prefix fill are modeled and tested here.
"""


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
    return None

def _exact(value, name, mask=(1 << 64) - 1):
    _exact_int(value, "value", 1 << 512, -(1 << 512))
    _exact_str(name, "name")
    _exact_int(mask, "mask", 1 << 512, -(1 << 512))
    # A native field read exactly: bool/float spellings never
    # alias, wide values wrap to the field width.
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value & mask


def _flag(value, name):
    _exact_bool(value, "value")
    _exact_str(name, "name")
    if type(value) is not bool:
        raise ValueError("%s must be an exact bool" % name)
    return value


def _bytes_like(value, name):
    if type(value) not in (bytes, bytearray, memoryview):
        raise ValueError("value must be an exact bytes-like buffer")
    _exact_str(name, "name")
    # A native byte buffer: str/list spellings never alias; no
    # copy of the caller's buffer.
    if isinstance(value, (bytes, bytearray)):
        return value
    if isinstance(value, memoryview):
        try:
            return value.cast("B")
        except (TypeError, ValueError):
            raise ValueError(
                "%s must be a contiguous byte buffer" % name)
    raise ValueError("%s must be a bytes-like buffer" % name)


def decode_varint(data, limit=5):
    """Bounded LEB128 decode, as the 0x61bd4f0 contract: at most
    `limit` bytes are consumed (the window passes buffer + 5 as the
    limit). Returns (value, bytes_consumed). Raises ValueError on a
    truncated or over-long encoding.
    """
    if type(data) not in (bytes, bytearray, memoryview):
        raise ValueError("data must be an exact bytes-like buffer")
    _exact_int(limit, "limit", 1 << 512, -(1 << 512))
    _exact_tables()
    data = _bytes_like(data, "varint buffer")
    if type(limit) is not int or limit < 0:
        raise ValueError("varint limit must be an exact count")
    value = 0
    for i in range(limit):
        if i >= len(data):
            raise ValueError("varint truncated")
        byte = data[i]
        value |= (byte & 0x7F) << (7 * i)
        if byte < 0x80:
            return value, i + 1
    raise ValueError("varint exceeds the 5-byte bound")


def parse_length_prefix(buf):
    """Inline length-prefix parse of the default-provider path.

    First byte below 0x80 is the length itself and the slice starts
    one byte later; otherwise a bounded varint at the buffer start
    gives the length and the slice starts past the varint.
    Returns (offset, length).
    """
    if type(buf) not in (bytes, bytearray, memoryview):
        raise ValueError("buf must be an exact bytes-like buffer")
    _exact_tables()
    buf = _bytes_like(buf, "length-prefix buffer")
    if not buf:
        raise ValueError("empty buffer")
    first = buf[0]
    if first < 0x80:
        return 1, first
    value, consumed = decode_varint(buf)
    return consumed, value


class StepFill:
    """Executable model of 0x5f08790 with injectable callees.

    Callables (each recorded in `events` in call order):
      dispatch_slot(): the +0x38 slot when it is not the known step.
      inner_advance(): the inner +0x20 virtual.
      inner_valid(): the inner +0x10 virtual; returns a bool.
      predicate(): the +0x10 virtual when it is not the known one;
        returns a bool.
      reader(): installs a status; returns (code, subcode, detail).
      report(): the levelled report on a nonzero reader code.
      provider(): the +0x50 slot when it is not the default one;
        returns (pointer, length).
      default_buffer(): the inner +0x18 buffer for the inline parse.
    Fixed inputs: known_step (bool), predicate_known (bool),
    provider_default (bool), width (this+0x60), perf_byte (the TLS
    perf byte), plus counters for the perf block.
    """

    def __init__(self, **kw):
        self.events = []
        self.counters = {"perf_148": 0}
        self.reported = []
        # On the dispatch-unequal path the called +0x38 slot performs
        # the step itself, so valid/status arrive preset by that slot
        # rather than from the inline inner advance; the caller may
        # seed them via initial_valid / initial_status.
        _status = kw.get("initial_status", (0, 0, None))
        if not isinstance(_status, (tuple, list)) or len(_status) != 3:
            raise ValueError(
                "initial_status must be a (code, subcode, detail) triple")
        _code, _sub, _detail = _status
        self.status = (_exact(_code, "status code", 0xFFFFFFFF),
                       _exact(_sub, "status subcode", 0xFFFFFFFF),
                       _detail)
        self.valid = _flag(kw.get("initial_valid", False), "initial_valid")
        self.cfg = kw

    def _call(self, name):
        _exact_str(name, "name")
        self.events.append(name)
        fn = self.cfg.get(name)
        return fn() if fn is not None else None

    def run(self):
        cfg = self.cfg
        # Dispatch: unequal +0x38 slot is called and the perf block
        # and inline inner advance are skipped.
        if not _flag(cfg.get("known_step", True), "known_step"):
            # perf_byte is unread on the dispatch arm (the called
            # slot performs the step); only the known-step arm
            # reads the TLS perf byte.
            self._call("dispatch_slot")
        else:
            # The TLS perf byte is one byte: 0x101 reads as 1.
            if _exact(cfg.get("perf_byte", 0), "perf byte", 0xFF) > 1:
                self._call("perf_helper")
                self.counters["perf_148"] += 1
            self._call("inner_advance")
            self.valid = _flag(self._call("inner_valid"), "inner_valid")
        width = _exact(cfg.get("width", 0), "width")
        if width:
            if _flag(cfg.get("predicate_known", True), "predicate_known"):
                if not self.valid:
                    return False, None
                self._reader()
            else:
                pred = _flag(self._call("predicate"), "predicate")
                if not pred:
                    # Rejoin the shared check: the predicate is
                    # called a second time and must be True.
                    if not _flag(self._call("predicate"), "predicate"):
                        return False, None
                    return self._provider()
                if not self.valid:
                    return False, None
                self._reader()
            # After the reader: shared check, then the fill gate.
            if _flag(cfg.get("predicate_known", True), "predicate_known"):
                if not (self.valid and self.status[0] == 0):
                    return False, None
            else:
                if not _flag(self._call("predicate"), "predicate"):
                    return False, None
                if not (self.valid and self.status[0] == 0):
                    return False, None
            return self._provider()
        # Width zero: no reader. Known predicate -> fill gate;
        # unknown predicate True -> provider, False -> False.
        if _flag(cfg.get("predicate_known", True), "predicate_known"):
            if not (self.valid and self.status[0] == 0):
                return False, None
        else:
            if not _flag(self._call("predicate"), "predicate"):
                return False, None
        return self._provider()

    def _reader(self):
        result = self._call("reader")
        if not isinstance(result, (tuple, list)) or len(result) != 3:
            raise ValueError(
                "reader must return a (code, subcode, detail) triple")
        code, sub, detail = result
        # Status code/subcode are dwords, validated before the
        # status slot is overwritten or a report fires.
        code = _exact(code, "status code", 0xFFFFFFFF)
        sub = _exact(sub, "status subcode", 0xFFFFFFFF)
        old_detail = self.status[2]
        self.status = (code, sub, detail)
        if old_detail is not None:
            self.events.append("free_old_detail")
        if code != 0:
            self._call("report")
            self.reported.append(detail)

    def _provider(self):
        if _flag(self.cfg.get("provider_default", True), "provider_default"):
            buf = self.cfg["default_buffer"]()
            offset, length = parse_length_prefix(buf)
            out = (offset, length, 0x100)
        else:
            result = self._call("provider")
            if not isinstance(result, (tuple, list)) or len(result) != 2:
                raise ValueError(
                    "provider must return a (pointer, length) pair")
            pointer, length = result
            # Pointer is opaque in the model; length is a qword.
            out = (pointer, _exact(length, "provider length"), 0x100)
        return True, out
