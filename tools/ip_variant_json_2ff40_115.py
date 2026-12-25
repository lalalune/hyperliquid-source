"""Model of node #115 Ip variant JSON writer, 0x5a2ff40 (RE-001).

The routine writes one JSON object member, {"Ip":<payload>}, into a
shared output buffer. It is a field/element writer inside larger
serializers: at the inspected call sites the caller appends JSON
punctuation ('[', ':') to the same buffer immediately before calling.

Pinned layout (see
research/work-items/RE-001-ip-variant-json-2ff40-115/):

- Output buffer: +0x00 capacity in bytes, +0x08 data pointer,
  +0x10 length in bytes. The routine reads all three fields and
  stores the length back after every append it performs.
- Context: rsi points at a context whose +0x00 word is the output
  buffer pointer. The same context pointer is forwarded to the
  payload writer; this routine reads no other context field.
- rdi is an opaque payload source, forwarded untouched to the
  payload writer; this routine never dereferences it.

Pinned behavior, reproduced exactly:

- Append order on the success path: '{', '"', the two key bytes
  "Ip" (pointer+length constant at 0x93a200, appended through the
  append-bytes helper 0x50a3510), '"', ':', the payload (appended
  by the payload writer 0x50a2ad0), and '}'.
- Before each of the five inline single-byte appends ('{', both
  quotes, ':', '}') the routine compares length with capacity
  and, only on equality, calls the grow helper 0x5963a10 with
  (rdi = buffer, edx = 1, ecx = 1, r8d = 1), reloads the length,
  and appends without re-testing capacity.
- The payload writer's status is the routine's return value,
  verbatim. A nonzero status returns immediately: the closing
  brace is not appended and the buffer keeps {"Ip": plus whatever
  partial payload the writer appended. On the success path the
  returned 0 is preserved across the closing-brace grow call
  (saved in r14 at 0x5a30099 and restored at 0x5a300a1).

The two helper callees are modeled only by their call-site
contracts; their bodies are not pinned. grow() is called exactly
when length == capacity and the pending append then proceeds, so
the model raises capacity to length + 1 (the minimum consistent
with the contract); the real growth policy is unknown.
append_bytes() appends all given bytes in order, growing as
needed by the callee's own (unpinned) mechanism. The payload is
whatever bytes the caller's payload writer appends; the model
takes the writer as a callable (value, ctx) -> status that
appends through ctx[0], mirroring the real signature.
"""

KEY = b"Ip"
MASK64 = (1 << 64) - 1


def _qword(name, value):
    """Read a capacity/length field at native qword width."""
    if type(value) is not int:
        # No %r of the refused value: an object whose __repr__
        # raises would replace this ValueError with its own
        # exception, unlike every other refusal in this model.
        raise ValueError("%s is not a qword" % name)
    return value & MASK64
KEY_ADDRESS = 0x93A200


def _exact_bytes(value, name):
    """Exact bytes/bytearray only: bytes() alone would spell a
    chunk from an int (five NULs for 5), a list of ints, or a
    subclass lying about its contents."""
    # Identity, not membership: tuple membership compares by
    # equality, so an int/list subclass whose metaclass answers
    # True to __eq__ passed as exact bytes and bytes() spelled
    # the chunk from it (five NULs for an int 5, the listed ints
    # for a list) -- the spellings above, not a byte buffer.
    if type(value) is not bytes and type(value) is not bytearray:
        raise ValueError("%s must be exact bytes" % name)
    return bytes(value)


def _dword(name, value):
    if type(value) is not int:
        raise ValueError("%s is not a dword" % name)
    return value & 0xFFFFFFFF


def _field(obj, name):
    # Only an exact str key in the instance dict is the stored
    # field: plain attribute access also finds a str-subclass key
    # hash-equal to data/length/capacity/grow_calls/append_log
    # (so the pinned layout is read from a key nobody stored),
    # and a field deleted after construction crashes raw with
    # AttributeError instead of refusing like every other
    # malformed spelling of the layout.
    try:
        state = object.__getattribute__(obj, "__dict__")
    except AttributeError:
        state = None
    if type(state) is dict:
        for key in state:
            if type(key) is str and key == name:
                return state[key]
    raise ValueError("buffer is missing field %r" % (name,))


OPEN_BRACE = 0x7B  # '{'
QUOTE = 0x22  # '"'
COLON = 0x3A  # ':'


class Buffer:
    """Growable byte buffer with the pinned layout.

    capacity/length are byte counts, mirroring +0x00/+0x10; data
    mirrors the +0x08 allocation (only data[:length] is live).
    grow_calls records the (edx, ecx, r8d) arguments of every
    grow-helper call this routine makes; append_log records the
    byte strings handed to the append-bytes helper.
    """

    def __init__(self, capacity=0, initial=b""):
        capacity = _qword("capacity", capacity)
        initial = _exact_bytes(initial, "initial")
        if capacity < len(initial):
            raise ValueError("capacity below initial length")
        self.capacity = capacity
        self.data = bytearray(capacity)
        self.data[: len(initial)] = initial
        self.length = len(initial)
        self.grow_calls = []
        self.append_log = []

    def _check_state(self):
        """Re-read the pinned layout before any append lands.

        A data/length/capacity triple replaced after construction
        (a list data, length past capacity, or a data allocation
        shorter than capacity) otherwise takes the first appends
        and then dies part-way, leaving a half-written member no
        run of the routine can produce.
        """
        data = _field(self, "data")
        if type(data) is not bytearray:
            raise ValueError("data must be an exact bytearray")
        if type(_field(self, "grow_calls")) is not list or \
                type(_field(self, "append_log")) is not list:
            raise ValueError("grow_calls/append_log must be exact lists")
        # Snapshot and validate both qwords before storing either
        # back, so a refusal leaves the layout untouched.
        length = _qword("length", _field(self, "length"))
        capacity = _qword("capacity", _field(self, "capacity"))
        if length > capacity:
            raise ValueError("length above capacity: buffer triple broken")
        if len(data) < capacity:
            raise ValueError("data shorter than capacity: buffer triple broken")
        self.length = length
        self.capacity = capacity

    def grow(self, edx, ecx, r8d):
        """The grow helper 0x5963a10, modeled by its call contract.

        Called by the routine only when length == capacity; the
        pending append proceeds afterwards without a re-check, so
        capacity rises to at least length + 1. The recorded
        arguments are the pinned constants.
        """
        args = (_dword("edx", edx), _dword("ecx", ecx),
                _dword("r8d", r8d))
        self._check_state()
        self.grow_calls.append(args)
        need = self.length + 1
        if self.capacity < need:
            self.data.extend(b"\x00" * (need - self.capacity))
            self.capacity = need

    def append_bytes(self, chunk):
        """The append-bytes helper 0x50a3510, modeled by contract.

        Appends every byte in order; any growth inside the helper
        is the callee's own business and is not recorded in
        grow_calls.
        """
        chunk = _exact_bytes(chunk, "chunk")
        self._check_state()
        end = self.length + len(chunk)
        if end > self.capacity:
            self.data.extend(b"\x00" * (end - self.capacity))
            self.capacity = end
        self.data[self.length : end] = chunk
        self.length = end
        self.append_log.append(chunk)

    def bytes(self):
        self._check_state()
        return bytes(self.data[: self.length])


def _append_inline(buf, byte):
    """One inline single-byte append, with the pinned growth gate:
    grow (with the constant arguments) exactly when the buffer is
    full, then write at data[length] without re-testing capacity.
    """
    buf._check_state()
    if buf.length == buf.capacity:
        buf.grow(1, 1, 1)
    buf.data[buf.length] = byte
    buf.length = (buf.length + 1) & MASK64


def write_ip_variant(value, ctx, payload_writer):
    """Write {"Ip":<payload>} into ctx[0]; return the payload
    writer's status verbatim.

    value is the opaque payload source (the routine's rdi),
    forwarded untouched. ctx mirrors the rsi context: ctx[0] is
    the output Buffer. payload_writer(value, ctx) appends the
    payload through ctx[0] and returns a status word; 0 is
    success.
    """
    # Refuse a malformed context/buffer/writer before the first
    # byte lands: a non-callable writer otherwise crashes raw
    # after {"Ip": is already in the buffer, and a dict/str ctx
    # or a fake buffer spells the pinned layout unchecked.
    # Identity here too: a dict subclass with a lying metaclass
    # passed the membership check and spelled ctx[0] through its
    # own __getitem__, though ctx is an exact list/tuple only.
    if (type(ctx) is not list and type(ctx) is not tuple) \
            or len(ctx) == 0:
        raise ValueError("ctx must be an exact list/tuple holding the buffer")
    buf = ctx[0]
    if type(buf) is not Buffer:
        raise ValueError("ctx[0] must be an exact Buffer")
    if not callable(payload_writer):
        raise ValueError("payload_writer is not callable")
    buf._check_state()
    _append_inline(buf, OPEN_BRACE)
    _append_inline(buf, QUOTE)
    buf.append_bytes(KEY)
    _append_inline(buf, QUOTE)
    _append_inline(buf, COLON)
    status = payload_writer(value, ctx)
    # 0x5a2ffd5 tests %rax (test %rax,%rax) and returns %rax verbatim on
    # nonzero status: only the low 64 bits of the status word exist.
    status = _qword("payload writer status", status)
    if status != 0:
        return status
    if ctx[0] is not buf:
        raise ValueError("payload writer replaced the context buffer")
    _append_inline(buf, 0x7D)  # '}'
    return 0
