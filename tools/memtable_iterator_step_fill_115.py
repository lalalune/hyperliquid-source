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


def _exact(value, name, mask=(1 << 64) - 1):
    # A native field read exactly: bool/float spellings never
    # alias, wide values wrap to the field width.
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value & mask


def _flag(value, name):
    if type(value) is not bool:
        raise ValueError("%s must be an exact bool" % name)
    return value


def _bytes_like(value, name):
    # A native byte buffer: str/list spellings never alias; no
    # copy of the caller's buffer.
    if type(value) in (bytes, bytearray):
        return value
    if type(value) is memoryview:
        # A wider-element view would be flattened by cast("B")
        # into a different byte string than it spells, and a
        # bytes/bytearray subclass could forge reads through
        # __getitem__; only exact byte buffers alias the slice.
        if value.ndim != 1 or value.format not in (None, "B", "b", "c"):
            raise ValueError("%s must be a byte buffer" % name)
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
    data = _bytes_like(data, "varint buffer")
    if type(limit) is not int or not 0 <= limit <= 5:
        # The decoder bound is five bytes (buffer + 5): a wider
        # limit decoded a six-byte spelling the window never reads.
        raise ValueError("varint limit must be an exact count "
                         "within the 5-byte bound")
    value = 0
    for i in range(limit):
        if i >= len(data):
            raise ValueError("varint truncated")
        byte = data[i]
        value |= (byte & 0x7F) << (7 * i)
        if byte < 0x80:
            # The 0x61bd4f0 result is a dword: bits a fifth byte
            # contributes above bit 31 wrap out, they do not widen
            # the length past 2**32 - 1.
            return value & 0xFFFFFFFF, i + 1
    raise ValueError("varint exceeds the 5-byte bound")


def parse_length_prefix(buf):
    """Inline length-prefix parse of the default-provider path.

    First byte below 0x80 is the length itself and the slice starts
    one byte later; otherwise a bounded varint at the buffer start
    gives the length and the slice starts past the varint.
    Returns (offset, length).
    """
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

    _CFG_KEYS = frozenset({
        "known_step", "perf_byte", "perf_helper", "dispatch_slot",
        "inner_advance", "inner_valid", "predicate_known",
        "predicate", "width", "reader", "report",
        "provider_default", "provider", "default_buffer",
        "initial_valid", "initial_status"})

    def __init__(self, **kw):
        if not set(kw) <= self._CFG_KEYS:
            raise ValueError("unknown StepFill config keys: %r"
                             % (sorted(set(kw) - self._CFG_KEYS),))
        self.events = []
        self.counters = {"perf_148": 0}
        self.reported = []
        # On the dispatch-unequal path the called +0x38 slot performs
        # the step itself, so valid/status arrive preset by that slot
        # rather than from the inline inner advance; the caller may
        # seed them via initial_valid / initial_status.
        _status = kw.get("initial_status", (0, 0, None))
        if type(_status) is not tuple or len(_status) != 3:
            raise ValueError(
                "initial_status must be a (code, subcode, detail) triple")
        _code, _sub, _detail = _status
        self.status = (_exact(_code, "status code", 0xFFFFFFFF),
                       _exact(_sub, "status subcode", 0xFFFFFFFF),
                       _detail)
        self.valid = _flag(kw.get("initial_valid", False), "initial_valid")
        self.cfg = kw

    def _call(self, name):
        # A callee the taken arm needs must exist and be callable:
        # a missing one silently returned None (spelling a dispatch
        # that never ran) and a non-callable crashed raw after its
        # event had already been recorded.
        fn = self.cfg.get(name)
        if not callable(fn):
            raise ValueError("%s callee is required" % name)
        self.events.append(name)
        return fn()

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
                # The perf counter is a native qword slot: only an
                # exact str key spells it (a str-subclass key
                # hash-equals "perf_148" without being it), and a
                # wide/negative preset wraps at qword width instead
                # of counting past 2**64. Validate before the
                # helper runs, then re-read after it: the helper
                # must not leave a bool/non-integer spelling for
                # the increment to silently alias.
                def perf_counter():
                    if type(self.counters) is not dict or not any(
                            type(key) is str and key == "perf_148"
                            for key in self.counters):
                        raise ValueError(
                            "perf counter must be an exact int")
                    return _exact(self.counters["perf_148"],
                                  "perf counter")
                perf_counter()
                self._call("perf_helper")
                self.counters["perf_148"] = (
                    perf_counter() + 1) & ((1 << 64) - 1)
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
        if type(result) is not tuple or len(result) != 3:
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
            # Like every other callee, the default-buffer call is
            # recorded in events (in call order) via _call, which
            # also refuses a missing/non-callable callee before
            # recording anything.
            buf = self._call("default_buffer")
            offset, length = parse_length_prefix(buf)
            out = (offset, length, 0x100)
        else:
            result = self._call("provider")
            if type(result) is not tuple or len(result) != 2:
                raise ValueError(
                    "provider must return a (pointer, length) pair")
            pointer, length = result
            # Pointer is opaque in the model; length is a qword.
            out = (pointer, _exact(length, "provider length"), 0x100)
        return True, out
