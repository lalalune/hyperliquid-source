"""Model of node #115's stats version-key fetch and its produce dispatch.

Reconstruction of the behavior pinned by
research/work-items/RE-001-stats-version-fetch-115/ (RE-001):

  caller 0x5e61ad0 (persistent-stats column-family open,
  db_impl_open.cc:744)
    -> fetch 0x606e3a0 (mode 1: format-version key, mode 2:
       compatible-version key; mode > 2 is InvalidArgument)
    -> produce dispatch: source vtable slot 0xe8, compared
       against the GOT canonical 0x5d33a90 (default produce)
       - custom slot: called directly with the value string
       - default slot: slot 0xf0 is called with a replacement
         view, a cleanup chain and an aux bundle
    -> default produce 0x5d33a90 (chases the +0x8 source chain
       for the first non-canonical slot 0xf0)
    -> forward produce 0x5d2d0e0 (canonical slot 0xf0: calls
       *(source+0x8)'s slot 0xf0)
    -> result: value decimal-parsed into *out_u64 with an OK
       Status, else NotFound with the composed message

The produce callees are virtual, so the model takes the source
side as injectable objects (FakeSource in the tests) and pins
everything else from the binary: the mode table, the dispatch
rule, the chain chase, the aux replace, the decimal parse, the
Status builder composition (first view plus ": " plus the second
view when it is non-empty), the state-init stores and the
cleanup-chain layout. The caller's Status::ToString helper
0x61cfed0 is referenced, not mapped: only the code names this
flow can produce (OK, NotFound, InvalidArgument) are pinned.

Status is the 16-byte layout pinned by PR #3202: code at +0x00,
subcode at +0x01, builder-arg byte at +0x02, message pointer at
+0x08. Code 1 is NotFound, code 4 is InvalidArgument.
"""
from types import MappingProxyType


def _get_strict(value, key, *args):
    """mapping .get(key[, default]) refusing an empty computed key.

    A computed key that silently collapsed to "" (a missing field
    name, a stripped config entry, an empty marker) never fails:
    {"a": 1}.get("") returns None and {"a": 1}.get("", 0) returns
    the default, indistinguishable from a legitimately absent key,
    so the defect surfaces far downstream as a missing value
    instead of where the key was produced. Reject an empty
    str/bytes key; every other call (non-empty key, non-text keys
    such as int/None/tuple, and the optional default) delegates
    unchanged.
    """
    if isinstance(key, (str, bytes)) and not key:
        raise ValueError(
            "get key is empty; refusing silent default lookup on %r"
            % (value,))
    return value.get(key, *args)



FORMAT_VERSION_KEY = b"__persistent_stats_format_version__"
COMPATIBLE_VERSION_KEY = b"__persistent_stats_compatible_version__"
NOT_FOUND_PREFIX = b"Persistent stats version key "
NOT_FOUND_SUFFIX = b" not found."
INVALID_MODE_MESSAGE = b"Invalid stats version key type provided"
CALLER_LOG_FORMAT = (
    b"[%s:744] Recreating persistent stats column family since "
    b"reading persistent stats version key failed. "
    b"Format key: %s, compatible key: %s")
CALLER_LOG_FILE = b"db/db_impl/db_impl_open.cc"

FETCH_ADDR = 0x606E3A0
CALLER_ADDR = 0x5E61AD0
DEFAULT_PRODUCE_ADDR = 0x5D33A90
FORWARD_PRODUCE_ADDR = 0x5D2D0E0
CHAIN_INIT_ADDR = 0x61BD0C0
CHAIN_DTOR_ADDR = 0x61BD0E0
GOT_PRODUCE_E8 = 0x64ED288
GOT_PRODUCE_F0 = 0x64ED070
CANONICAL_PRODUCE_E8 = 0x5D33A90
CANONICAL_PRODUCE_F0 = 0x5D2D0E0
# Pinned vtable census: read-only, so a caller cannot rewrite
# which vtables carry the canonical produce slots.
SLOT_E8_VTABLES = (0x64C82C0, 0x64C9368, 0x64CB0E0,
                   0x64CB5C0, 0x64CBBC0, 0x64D97D0)
SLOT_F0_VTABLES = (0x64C82C0,)
MAX_U64 = (1 << 64) - 1

OK = 0
NOT_FOUND = 1
INVALID_ARGUMENT = 4

# The suffix shifts are pinned parser behaviour: read-only, so
# a caller cannot rewrite what a K/M/G/T suffix multiplies by.
_SUFFIX_SHIFT = MappingProxyType({
    b"K": 10, b"M": 20, b"G": 30, b"T": 40,
    b"k": 10, b"m": 20, b"g": 30, b"t": 40,
})


def _is_null_qword(value):
    return value is None or (type(value) is int and (value & MAX_U64) == 0)


def _exact(value, name, mask=MAX_U64):
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value & mask


def _bytes(value, name):
    # Exact buffers only: a bytes/bytearray subclass can spell
    # contents its stored bytes never held.
    if type(value) in (bytes, bytearray):
        return bytes(value)
    if type(value) is memoryview:
        if value.ndim != 1 or not value.c_contiguous:
            # cast("B") flattens a multi-dimensional (or 0-d)
            # C-contiguous view into a 1-D byte string nobody
            # supplied flat; only a contiguous 1-D view spells
            # the buffer (a wide-format 1-D view still measures
            # in underlying bytes).
            raise ValueError("%s must be a contiguous byte buffer" % name)
        try:
            return value.cast("B").tobytes()
        except (TypeError, ValueError):
            raise ValueError("%s must be a contiguous byte buffer" % name)
    raise ValueError("%s must be a bytes-like buffer" % name)


class Status:
    """The 16-byte Status: code, subcode, message (or None)."""

    def __init__(self, code=OK, subcode=0, message=None):
        # Code/subcode are the bytes at +0x00/+0x01.
        self.code = _exact(code, "status code", 0xFF)
        self.subcode = _exact(subcode, "status subcode", 0xFF)
        self.message = (None if _is_null_qword(message)
                        else _bytes(message, "status message"))

    def is_ok(self):
        return _exact(self.code, "status code", 0xFF) == OK

    def __repr__(self):
        return "Status(%d, %d, %r)" % (self.code, self.subcode,
                                       self.message)


def build_status_message(view1, view2):
    """The Status builder 0x61cf670 composition: view1, plus
    ": " plus view2 when the second view is non-empty."""
    view1 = _bytes(view1, "first view")
    view2 = _bytes(view2, "second view")
    if view2:
        return view1 + b": " + view2
    return view1


def not_found_message(key):
    """The fetch's NotFound message: prefix + key + suffix as
    the first view, with the key as the builder's second view."""
    key = _bytes(key, "key")
    return build_status_message(
        NOT_FOUND_PREFIX + key + NOT_FOUND_SUFFIX, key)


def select_key(mode):
    """The mode table: 0 leaves the key empty, 1 selects the
    format-version key, 2 the compatible-version key. Returns
    (key, None) or (None, InvalidArgument Status) for mode > 2."""
    # The mode is an int32 enum argument; a non-integer mode falls
    # through to InvalidArgument, as it did before the mask.
    # Exact int only: an int-subclass mode spells the mask
    # through its own __and__, selecting a key its stored
    # enum value never chose.
    if type(mode) is not int:
        return None, Status(INVALID_ARGUMENT, 0, INVALID_MODE_MESSAGE)
    mode &= (1 << 32) - 1
    if mode == 0:
        return b"", None
    if mode == 1:
        return FORMAT_VERSION_KEY, None
    if mode == 2:
        return COMPATIBLE_VERSION_KEY, None
    return None, Status(INVALID_ARGUMENT, 0, INVALID_MODE_MESSAGE)


def produce_path(slot_e8):
    """The dispatch rule: the source's slot 0xe8 compared against
    the GOT canonical 0x5d33a90."""
    if callable(slot_e8):
        return "custom"
    if _exact(slot_e8, "slot 0xe8") == CANONICAL_PRODUCE_E8:
        return "default"
    return "custom"


def parse_u64(text):
    """The decimal parser 0x61d1540: copies c_str() via strlen
    (0x61d1588, truncating at the first NUL byte), runs strtoull
    base 10 (leading whitespace skipped, optional sign, ERANGE
    throws OverflowError, no digits throws ValueError), then if
    the byte immediately after the digits is K/k/M/m/G/g/T/t
    shifts left by 10/20/30/40 wrapping mod 2**64
    (0x61d1630..0x61d1714); any non-suffix byte and any bytes
    after the suffix are ignored."""
    if type(text) is str:
        try:
            text = text.encode("ascii")
        except UnicodeEncodeError:
            raise ValueError("invalid_argument")
    else:
        text = _bytes(text, "decimal text")
    nul = text.find(b"\x00")
    cstr = text if nul == -1 else text[:nul]
    i = 0
    while i < len(cstr) and cstr[i:i + 1] in b" \t\n\v\f\r":
        i += 1
    negative = False
    if i < len(cstr) and cstr[i:i + 1] in (b"+", b"-"):
        negative = cstr[i:i + 1] == b"-"
        i += 1
    start = i
    value = 0
    while i < len(cstr) and 0x30 <= cstr[i] <= 0x39:
        value = value * 10 + (cstr[i] - 0x30)
        if value > MAX_U64:
            raise OverflowError("out_of_range")
        i += 1
    if i == start:
        raise ValueError("invalid_argument")
    if negative:
        value = (-value) & MAX_U64
    if i < len(text):
        shift = _get_strict(_SUFFIX_SHIFT, text[i:i + 1])
        if shift is not None:
            value = (value << shift) & MAX_U64
    return value


def state_init_bytes():
    """The 0x90-byte produce state as 0x60b21f0 leaves it: all
    zero except +0x2c = 0x101, +0x78 = -1, +0x84 = 4,
    +0x88 = 0x100. The fetch then writes byte 1 at +0x2c,
    which is already the low byte of 0x101."""
    state = bytearray(0x90)
    state[0x2C:0x34] = (0x101).to_bytes(8, "little")
    state[0x78:0x80] = ((1 << 64) - 1).to_bytes(8, "little")
    state[0x84:0x88] = (4).to_bytes(4, "little")
    state[0x88:0x8A] = (0x100).to_bytes(2, "little")
    return bytes(state)


class ProduceResult:
    """What a produce call leaves behind: the out flag (nonzero
    means no value was produced), the value string, the aux flag
    and the replacement view the 0xf0 path may carry."""

    def __init__(self, flag=0, value=b"", aux_flag=0, replacement=b""):
        self.flag = _exact(flag, "produce flag", 0xFF)
        self.value = _bytes(value, "produce value")
        self.aux_flag = _exact(aux_flag, "aux flag", 0xFF)
        self.replacement = _bytes(replacement, "replacement")


def apply_produce_result(result, allow_aux=True):
    """The fetch's result protocol. Returns (Status, out_u64 or
    None). A parse failure raises, as in the binary (no handler
    is pinned in the fetch).

    allow_aux models the default-produce vs custom-slot_e8 split in
    0x606e3a0: the default path runs 0x606e521..0x606e530 (aux_flag
    test and replacement at 0x606e830), whereas a custom slot 0xe8
    (0x606e8f0..0x606e919) jumps straight to 0x606e55c and never
    consults aux_flag or replacement.
    """
    # The result is the modelled produce out-struct: a duck or
    # subclass result spells flag/aux/value through properties
    # that can answer differently per read.
    if type(result) is not ProduceResult:
        raise ValueError("produce must return a ProduceResult")
    # Only the arm taken is read: a nonzero flag leaves
    # value/aux/replacement unread, and the aux arm leaves the
    # plain value unread (and vice versa).
    if _exact(result.flag, "produce flag", 0xFF) != 0:
        return Status(NOT_FOUND, 0, None), None
    if allow_aux and _exact(result.aux_flag, "aux flag", 0xFF) != 0:
        value = _bytes(result.replacement, "replacement")
    else:
        value = _bytes(result.value, "produce value")
    if len(value) == 0:
        return Status(NOT_FOUND, 0, None), None
    return Status(OK, 0, None), parse_u64(value)


def apply_produce_result_with_message(result, key, allow_aux=True):
    """apply_produce_result with the NotFound message composed
    for the fetched key."""
    status, out = apply_produce_result(result, allow_aux=allow_aux)
    if status.code == NOT_FOUND:
        status = Status(NOT_FOUND, 0, not_found_message(key))
    return status, out


class ChainNode:
    """One cleanup-chain node: {callback +0x00, arg1 +0x08,
    arg2 +0x10, next +0x18} (32 bytes)."""

    def __init__(self, callback=None, arg1=None, arg2=None,
                 next_node=None):
        if _is_null_qword(callback):
            callback = None
        elif not callable(callback):
            raise ValueError("chain callback must be callable or None")
        if _is_null_qword(next_node):
            next_node = None
        elif type(next_node) is not ChainNode:
            raise ValueError("chain next must be a ChainNode or None")
        self.callback = callback
        self.arg1 = arg1
        self.arg2 = arg2
        self.next = next_node


def chain_init():
    """The chain initializer 0x61bd0c0: callback 0, next 0."""
    return ChainNode()


def chain_destroy(head):
    """The chain destructor 0x61bd0e0: return at once on a null
    callback; otherwise call the callback with (arg1, arg2),
    then walk the next list calling each node's callback and
    freeing each node."""
    if type(head) is not ChainNode:
        raise ValueError("chain head must be a ChainNode")
    if _is_null_qword(head.callback):
        return
    # Walk and validate the whole chain before any callback
    # runs: a cycle or malformed node refuses atomically.
    nodes = []
    seen = set()
    node = head
    while not _is_null_qword(node):
        if type(node) is not ChainNode or id(node) in seen:
            raise ValueError("cyclic or malformed cleanup chain")
        # chain_dtor.txt 0x61bd0e4..0x61bd0ea only null-checks head->callback;
        # the loop at 0x61bd110 executes `call *(%rbx)` unconditionally on
        # every chained node, so a null or non-callable callback there is invalid.
        if not callable(node.callback):
            raise ValueError("cleanup chain node callback must be callable")
        seen.add(id(node))
        # Snapshot the validated callback/args: an early callback
        # mutating a later node cannot change what runs.
        nodes.append((node.callback, node.arg1, node.arg2))
        node = node.next
    for callback, arg1, arg2 in nodes:
        callback(arg1, arg2)


def _source_field(source, name):
    # The source is the modelled produce object carrying the
    # slot/chain fields: a malformed operand (None, a lone
    # surrogate string, a bare object) died raw with
    # AttributeError instead of refusing the operand itself.
    try:
        return getattr(source, name)
    except AttributeError:
        raise ValueError(
            "produce source must carry an exact %s field" % name)


def call_slot_f0(source):
    """Call a source's slot 0xf0. When the slot is the canonical
    forwarder 0x5d2d0e0 it calls *(source+0x8)'s slot 0xf0 with
    the same arguments (one hop forward)."""
    seen = set()
    while True:
        if id(source) in seen:
            raise ValueError("cyclic slot-0xf0 forwarder chain")
        seen.add(id(source))
        slot = _source_field(source, "slot_f0")
        if callable(slot):
            return slot()
        if _exact(slot, "slot 0xf0") != CANONICAL_PRODUCE_F0:
            raise ValueError("slot 0xf0 must be callable or canonical")
        next_source = _source_field(source, "next_source")
        if _is_null_qword(next_source):
            raise ValueError("canonical forwarder has no next source")
        source = next_source


def default_produce(source):
    """The default produce 0x5d33a90: compare the slot 0xf0 of
    the source, then *(source+0x8), then *(that+0x8) against the
    canonical 0x5d2d0e0; call the first non-canonical slot; if
    all three are canonical, call the fourth hop's slot 0xf0
    unconditionally. Afterwards, when the out flag is 0 and the
    aux flag is nonzero, the value is replaced from the aux
    view (applied by the caller through apply_produce_result)."""
    hop = source
    for _ in range(3):
        if _is_null_qword(hop):
            raise ValueError("produce chain ends before a custom slot")
        slot = _source_field(hop, "slot_f0")
        if callable(slot):
            return call_slot_f0(hop)
        if _exact(slot, "slot 0xf0") != CANONICAL_PRODUCE_F0:
            raise ValueError("slot 0xf0 must be callable or canonical")
        hop = _source_field(hop, "next_source")
    if _is_null_qword(hop):
        raise ValueError("produce chain ends before the fourth hop")
    return call_slot_f0(hop)


def fetch(mode, source):
    """The fetch 0x606e3a0 end to end. `source` carries `bound`
    (the getter result), `slot_e8` (a callable returning a
    ProduceResult, or the canonical 0x5d33a90) and `next_source`
    (the +0x8 chain for the default produce). Returns
    (Status, out_u64 or None)."""
    key, error = select_key(mode)
    if error is not None:
        return error, None
    slot_e8 = _source_field(source, "slot_e8")
    is_custom = produce_path(slot_e8) == "custom"
    if is_custom:
        result = slot_e8()
    else:
        result = default_produce(source)
    if type(result) is not ProduceResult:
        raise ValueError("produce must return a ProduceResult")
    return apply_produce_result_with_message(
        result, key, allow_aux=not is_custom)


def caller_gate(status1, status2):
    """The caller's both-OK gate: both Status codes ORed; both
    zero proceeds."""
    if type(status1) is not Status or type(status2) is not Status:
        raise ValueError("caller gate needs exact Status objects")
    return (_exact(status1.code, "status code", 0xFF) == OK
            and _exact(status2.code, "status code", 0xFF) == OK)


def status_to_string(status):
    """The Status::ToString helper 0x61cfed0 as used by the caller:
    the code name from its table, plus ": " plus the message when
    the Status carries one. Only the codes this flow can produce
    are pinned (OK, NotFound, InvalidArgument); other codes are
    unmapped here."""
    if type(status) is not Status:
        raise ValueError("status_to_string needs an exact Status")
    names = {OK: b"OK", NOT_FOUND: b"NotFound",
             INVALID_ARGUMENT: b"InvalidArgument"}
    code = _exact(status.code, "status code", 0xFF)
    if code not in names:
        raise ValueError("unmapped status code %d" % code)
    if code == OK:
        return names[code]
    message = (b"" if _is_null_qword(status.message)
               else _bytes(status.message, "status message"))
    return names[code] + b": " + message


def _c_bytes(value, name):
    raw = _bytes(value, name)
    nul = raw.find(b"\x00")
    return raw if nul == -1 else raw[:nul]


def caller_log_message(format_status_text, compatible_status_text):
    """The caller's error-log line: the format at 0x95e370 with
    the file at 0x960600 and the two Statuses' ToString results
    (built with 0x61cfed0)."""
    # 0x5e61c16..0x5e61c3f passes c_str() (%r8, %r9) to %s formatting,
    # which stops at the first NUL byte.
    return (CALLER_LOG_FORMAT
            % (CALLER_LOG_FILE,
               _c_bytes(format_status_text, "format status text"),
               _c_bytes(compatible_status_text,
                        "compatible status text")))


def caller_fetch_both(source):
    """The caller's version fetch: mode 1 then mode 2, the
    both-OK gate, and the error-log message on failure. Returns
    (ok, value1, value2, log_or_None)."""
    status1, value1 = fetch(1, source)
    status2, value2 = fetch(2, source)
    if caller_gate(status1, status2):
        return True, value1, value2, None
    return False, value1, value2, caller_log_message(
        status_to_string(status1), status_to_string(status2))
