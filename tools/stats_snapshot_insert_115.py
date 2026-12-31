"""Model of node #115's stats-snapshot insert and its caller.

Reconstruction of the pipeline pinned by
research/work-items/RE-001-stats-snapshot-insert-115/ (RE-001):

  caller 0x5d4cc80 (builds the 0x70-byte snapshot node, two
  vtable types selected by the flag at source+0x4c9)
    -> type A: node_init 0x606c680 (locked lookup 0x5d52660)
    -> type B: insert 0x606ef50 (drives the source iterator,
       parses #-delimited keys, rebuilds the embedded map)
    -> owner vtable slot 7 (copies the node's header into the owner)

The node holds an embedded std::map<std::string, u64> at +0x28,
a flag byte at +0x60 and a back-pointer to the source at +0x68.
The insert replaces the node's map with a freshly built one; the
old tree is freed. The iterator behind the source object is
virtual, so the model takes its entries as (key view, value
view) pairs in iteration order and pins everything else from
the binary: the state-init bytes, the %010d seek format, the
delimited-key parse, the version-key skip, the decimal value
parse, the lower-bound duplicate rule (std::map::operator[] overwrite — last occurrence wins),
the map-node layout and the three merge cases.

Status is the 16-byte layout pinned by PR #3202: code at +0x00
(u16), subcode at +0x02 (u32), message pointer at +0x08.
Code 4 is InvalidArgument. The only Status this work item
produces is the caller's "stats_iterator not preallocated."
"""

import functools

FORMAT_VERSION_KEY = b"__persistent_stats_format_version__"
COMPATIBLE_VERSION_KEY = b"__persistent_stats_compatible_version__"
SEEK_FORMAT = "%010d"
NOT_PREALLOCATED_MSG = "stats_iterator not preallocated."
DELIMITER = b"#"
MAX_U64 = (1 << 64) - 1
NODE_SIZE = 0x70
MAP_NODE_SIZE = 0x48
SSO_LIMIT = 15

INSERT_ADDR = 0x606EF50
CALLER_ADDR = 0x5D4CC80
WRAPPER_ADDR = 0x606F920
VTABLE_A = 0x64D2C28
VTABLE_B = 0x64D2C90
SLOTS_A = [0x606C5E0, 0x606C660, 0x606C180, 0x606C6B0,
           0x606C190, 0x606C170, 0x606C1A0, 0x606C1E0]
SLOTS_B = [0x606E250, 0x606E2D0, 0x606DDF0, 0x606F920,
           0x606DE00, 0x606C170, 0x606DE10, 0x606DE50]

OK = 0
INVALID_ARGUMENT = 4


def _is_null_qword(value):
    # Pointer qwords (slot r8, source +0x68, old node, header
    # +0x58, Status message +0x08) read an exact-int spelling
    # wrapping to 0 as the same null as None; opaque tokens
    # stay live.
    return value is None or (type(value) is int
                             and value & MAX_U64 == 0)


def _qword(value):
    # Bound/lower/upper are qwords (node +0x08/+0x10/+0x18): a
    # bool spelling aliases 0/1 inside the range comparisons and
    # a float spelling truncates through the seek format, so
    # neither spells the modelled qword.
    if type(value) is not int:
        raise ValueError("qword field must be an exact integer")
    return value & MAX_U64


def _exact_bytes(value, name):
    if type(value) is not bytes:
        raise ValueError("%s must be exact bytes" % name)
    return value


def _field(record, name):
    # Only an exact dict is the documented record: a dict
    # subclass can lie through __getitem__/__iter__ about the
    # fields it spells (cf. hourly_line_framing_115 and
    # slow_abci_block_sender_115 _exact_field, and the
    # _exact_dict helpers in sibling models).
    if type(record) is not dict:
        raise ValueError('record must be an exact dict')
    # A str-subclass key hash/eq-matches the documented field name,
    # so plain subscript would read the field from a key that is
    # not the field name. Only an exact str key spells the field;
    # a missing one keeps KeyError.
    if not any(type(key) is str and key == name for key in record):
        raise KeyError(name)
    return record[name]


def _check_store_key(record, name):
    # A pre-existing respelled key would keep the store under that
    # spelling (the exact-key store lands in the same slot).
    if any(key == name and type(key) is not str for key in record):
        raise ValueError("%s key is not an exact str" % name)

def _optional_field(record, name, default):
    # Like _field for a field whose absence spells the default:
    # absent reads as the default, but a respelled key refuses
    # instead of spelling the field through .get().
    if any(type(key) is str and key == name for key in record):
        return record[name]
    if any(key == name for key in record):
        raise ValueError("%s key is not an exact str" % name)
    return default


class Status:
    """The 16-byte Status: code, subcode, message (or None)."""

    def __init__(self, code=OK, subcode=0, message=None):
        # Code/subcode are the bytes at +0x00/+0x01.
        for value in (code, subcode):
            if type(value) is not int:
                raise ValueError("status code/subcode must be integers")
        self.code = code & 0xFF
        self.subcode = subcode & 0xFF
        self.message = message

    def ok(self):
        if type(self.code) is not int:
            raise ValueError("status code must be an exact integer")
        return (self.code & 0xFF) == OK

    def copy(self):
        return Status(self.code, self.subcode,
                      None if _is_null_qword(self.message)
                      else str(self.message))


def state_init_bytes():
    """The 0x90-byte struct 0x60b21f0 writes: all zero except
    +0x2c = 0x101, +0x78 = -1, +0x84 = 4, +0x88 = 0x100.
    Its second argument is never read."""
    buf = bytearray(0x90)
    buf[0x2C:0x34] = (0x101).to_bytes(8, "little")
    buf[0x78:0x80] = MAX_U64.to_bytes(8, "little")
    buf[0x84:0x88] = (4).to_bytes(4, "little")
    buf[0x88:0x8A] = (0x100).to_bytes(2, "little")
    return bytes(buf)


def format_seek_bound(node_count, bound):
    """Return the ten characters preceding the seek buffer's NUL."""
    # 0x606eff0 selects the larger unsigned qword. The %010d conversion
    # uses its signed low dword. The 11-byte buffer includes the NUL.
    chosen = max(_qword(node_count), _qword(bound))
    signed = ((chosen + (1 << 31)) & 0xFFFFFFFF) - (1 << 31)
    return (SEEK_FORMAT % signed).encode("ascii")[:10]


def compare_keys(a, b):
    """0x5d498c0: memcmp on the common prefix, else the length
    difference clamped to the int32 range."""
    a = _exact_bytes(a, "key")
    b = _exact_bytes(b, "key")
    n = min(len(a), len(b))
    for i in range(n):
        if a[i] != b[i]:
            return a[i] - b[i]
    diff = len(a) - len(b)
    if diff > 0x7FFFFFFF:
        return 0x7FFFFFFF
    if diff < -0x80000000:
        return -0x80000000
    return diff


_SUFFIX_SHIFTS = {ord("K"): 10, ord("M"): 20, ord("G"): 30, ord("T"): 40,
                  ord("k"): 10, ord("m"): 20, ord("g"): 30, ord("t"): 40}


def parse_decimal(text):
    """0x61d1540: decimal parser built on strtoull. Leading
    whitespace is skipped, an optional + or - sign applies (a
    leading - wraps modulo 2**64), then digits are consumed. The
    single character right after the digits may be a suffix
    letter (K/M/G/T, case-insensitive) shifting left by
    10/20/30/40 with bits shifted out lost; anything else, and
    anything after the suffix, is ignored. No digits at all
    raises ValueError (invalid_argument); a strtoull overflow
    raises OverflowError (out_of_range)."""
    if type(text) is bytes:
        text = text.decode("latin-1")
    elif type(text) is not str:
        raise ValueError("decimal text must be exact str/bytes")
    i = 0
    while i < len(text) and text[i] in " \t\n\v\f\r":
        i += 1
    negative = False
    if i < len(text) and text[i] in "+-":
        negative = text[i] == "-"
        i += 1
    start = i
    # strtoull consumes ASCII digits only: str.isdigit()/int()
    # also accept non-ASCII digits (Arabic-Indic, fullwidth), so
    # parse_decimal("\uff14\uff12") returned 42 where the native
    # parser sees no digits and raises invalid_argument.
    while i < len(text) and "0" <= text[i] <= "9":
        i += 1
    if i == start:
        raise ValueError("invalid_argument: no digits in %r" % text)
    # 0x61d15e7 (__isoc23_strtoull): strip leading zeros before converting
    # so arbitrary-length zero-padded inputs parse cleanly and oversized
    # magnitudes raise OverflowError (ERANGE) instead of Python's
    # int_max_str_digits ValueError.
    digits = text[start:i].lstrip("0") or "0"
    if len(digits) > 20:
        raise OverflowError("out_of_range: %r" % text)
    value = int(digits)
    if value > MAX_U64:
        raise OverflowError("out_of_range: %r" % text)
    if i < len(text):
        shift = _SUFFIX_SHIFTS.get(ord(text[i]))
        if shift is not None:
            value = (value << shift) & MAX_U64
    if negative:
        value = (-value) & MAX_U64
    return value


def parse_delimited_key(text, bound):
    """0x606eb60: parse a #-delimited versioned key. Returns
    (sequence, key). No '#' -> (2**64-1, b''). The prefix before
    the first '#' is decimal-parsed; a parsed value below the
    bound (unsigned) -> (2**64-1, b''). Otherwise the sequence
    is the parsed value and the key is the suffix after '#'
    (empty when '#' is the last byte)."""
    if type(text) is str:
        text = text.encode("latin-1")
    elif type(text) is not bytes:
        raise ValueError("delimited key must be exact str/bytes")
    pos = text.find(DELIMITER)
    if pos < 0:
        return MAX_U64, b""
    sequence = parse_decimal(text[:pos])
    if sequence < _qword(bound):
        return MAX_U64, b""
    return sequence, text[pos + 1:]


class MapNode:
    """One 0x48-byte map entry: key string at +0x20 (SSO inline
    at +0x30 when len <= 15, heap otherwise, NUL at +0x30+len),
    value u64 at +0x40."""

    def __init__(self, key, value):
        # The key is the map string bytes and the value the u64
        # at +0x40: a list/dict key spelling or a bool value
        # aliasing 1 is not that entry.
        self.key = _exact_bytes(key, "map key")
        self.value = _qword(value)
        self.heap = len(self.key) > SSO_LIMIT

    def __repr__(self):
        return "MapNode(key=%r, value=%d, heap=%s)" % (
            self.key, self.value, self.heap)


class SnapshotNode:
    """The 0x70-byte snapshot node. `fields` holds the scalar
    slots; `entries` is the embedded map (key bytes -> value),
    kept in first-insertion order for the model and compared
    with compare_keys wherever order matters."""

    def __init__(self, node_type, source, lower, upper):
        if type(node_type) is not str or node_type not in ("A", "B"):
            raise ValueError("node_type must be exact \"A\" or \"B\"")
        self.node_type = node_type  # "A" or "B"
        self.source = source
        self.fields = {
            "bound": 0,          # +0x08
            "lower": _qword(lower),   # +0x10
            "upper": _qword(upper),   # +0x18
            "payload": None,     # +0x20 (fresh-allocation contents)
            "header_u32": 0,     # +0x50
            "header_u16": 0,     # +0x54
            "header_ptr": None,  # +0x58
            "flag": 1,           # +0x60
        }
        self.entries = {}
        self.released = False

    @property
    def vtable(self):
        return VTABLE_A if self.node_type == "A" else VTABLE_B

    @property
    def flag(self):
        val = _field(self.fields, "flag")
        if type(val) is not int:
            raise ValueError("flag must be an exact integer")
        return val & 0xFF

    def slot2_flag(self):
        # slot2_a.txt 0x606c184 / slot2_b.txt 0x606ddf4: movzbl 0x60(%rdi),%eax
        return self.flag

    def slot4_bound(self):
        # bound_getter.txt / slot4_a.txt: mov 0x8(%rdi),%rax; ret (u64)
        return _qword(_field(self.fields, "bound"))

    def slot5(self):
        return -1

    def slot6_payload_ptr(self):
        return "node+0x20"

    def delete(self):
        """Slot 0 destructor: free +0x58, free every map entry."""
        self.fields["header_ptr"] = None
        # 0x606c609: the freed tree root +0x30 belongs to the map
        # object at +0x20, so the payload view goes with it.
        self.fields["payload"] = None
        self.entries = {}
        self.released = True

    def deleting_delete(self):
        self.delete()

    def slot7_copy_header(self, owner):
        """Slot 7: copy the node's header into the owner."""
        # Header fields are a dword at +0x50 and a word at +0x54.
        if type(owner) is not dict:
            raise ValueError("owner must be an exact dict")
        # Read and validate every header field, and refuse
        # respelled owner store keys, before any write, so a
        # refused copy leaves the owner untouched.
        values = {}
        for name, mask in (("header_u32", 0xFFFFFFFF),
                           ("header_u16", 0xFFFF)):
            value = _field(self.fields, name)
            if type(value) is not int:
                raise ValueError("%s must be an exact integer" % name)
            values[name] = value & mask
        header_ptr = _field(self.fields, "header_ptr")
        for name in ("header_u32", "header_u16", "header_ptr"):
            _check_store_key(owner, name)
        for name, value in values.items():
            owner[name] = value
        # 0x606c21c calls 0x61cf610, which sizes the copy with strlen
        # (0x61cf621): the duplicate ends at the first NUL.
        owner["header_ptr"] = (None if _is_null_qword(header_ptr)
                               else str(header_ptr).split("\0", 1)[0])
        return owner


def node_init(node, lower, upper, source_tree):
    """0x606c680 + 0x5d52660: the flag-0 (type A) fill. When
    node+0x68 (source) is null, skips the lookup, clears node+0x60
    and returns 0 (0x606c688..0x606c6a0). Otherwise looks up the
    first tree node with key in [lower, upper); on a hit writes
    the key into node+0x08 and deep-copies that node's map into
    node+0x20's map slot, returning 1; on a miss returns 0 and
    writes nothing. `source_tree` is a sorted list of (key,
    map-dict) pairs. Sets node+0x60 to the result."""
    if type(node) is not SnapshotNode:
        raise ValueError("node must be an exact SnapshotNode")
    if _is_null_qword(node.source):
        node.fields["flag"] = 0
        return 0
    found_key, found_map = locked_lookup(source_tree, lower, upper)
    if found_key is None:
        node.fields["flag"] = 0
        return 0
    node.fields["bound"] = found_key
    # 0x606c697 passes node+0x20 as the map copy's destination and
    # 0x5d4e1a3..0x5d4e214 store its root/leftmost/rightmost/count at
    # dst+0x10..+0x28 = node+0x30..+0x48: that is the embedded map,
    # so the copy replaces the node's entries as well.
    node.fields["payload"] = dict(found_map)
    node.entries = dict(found_map)
    node.fields["flag"] = 1
    return 1


def locked_lookup(tree, lower, upper):
    """0x5d52660: first tree node with key in [lower, upper).
    Returns (key, map) on a hit, (None, None) on a miss."""
    lower, upper = _qword(lower), _qword(upper)
    if type(tree) not in (list, tuple):
        raise ValueError("source tree must be an exact list/tuple")
    for pair in tree:
        if type(pair) not in (list, tuple) or len(pair) != 2:
            raise ValueError("tree entry must be an exact (key, map) pair")
        key, entries = pair
        # 0x5d5271d..0x5d52738 reuse the compared qword for the store.
        key = _qword(key)
        if lower <= key < upper:
            if type(entries) is not dict:
                raise ValueError("tree map must be an exact dict")
            return key, dict(entries)
    return None, None


def map_copy(dst, src):
    """0x5d4e140: deep-copy the src map into dst (old dst tree
    cleared first)."""
    if type(dst) is not dict or type(src) is not dict:
        raise ValueError("map copy needs exact dicts")
    dst.clear()
    dst.update(dict(src))


def lower_bound_position(entries, key):
    """0x5d6c600: returns (parent_key, insert_pos) where
    insert_pos is None when the key already exists, the string
    'header' when it sorts after every entry, else the first
    entry key >= the new key."""
    if type(entries) not in (list, tuple):
        raise ValueError("entries must be an exact list/tuple")
    _exact_bytes(key, "key")
    ordered = sorted(entries, key=functools.cmp_to_key(compare_keys))
    for existing in ordered:
        if compare_keys(key, existing) == 0:
            return existing, None
        if compare_keys(key, existing) < 0:
            return existing, existing
    return None, "header"


def insert(node, bound, upper, source_bound, entries):
    """0x606ef50: rebuild the node's map from the iterator's
    entries. `entries` is the iterator's (key view, value view)
    pairs in iteration order; `source_bound` is *(source+0xac0).
    Returns the node. The state struct, the seek key and the
    produce call are recorded, not executed (the iterator is
    virtual)."""
    if type(node) is not SnapshotNode:
        raise ValueError("node must be an exact SnapshotNode")
    if _is_null_qword(node.source):
        node.fields["flag"] = 0
        return node
    if type(entries) not in (list, tuple):
        raise ValueError("entries must be an exact list/tuple")
    for pair in entries:
        if type(pair) not in (list, tuple) or len(pair) != 2:
            raise ValueError("entry must be an exact (key, value) pair")
    _state = state_init_bytes()
    _seek = format_seek_bound(node.fields["bound"], bound)
    _produced = (node.source, _state, source_bound)
    if not entries:
        node.fields["flag"] = 0
        node.released = True
        return node
    first_key, _first_value = entries[0]
    first_seq, _first_suffix = parse_delimited_key(first_key, bound)
    node.fields["bound"] = first_seq
    if first_seq > _qword(upper):
        node.fields["flag"] = 0
        node.released = True
        return node
    node.fields["flag"] = 1
    local = {}
    for key_view, value_view in entries:
        seq, suffix = parse_delimited_key(key_view, bound)
        # 0x606f276..0x606f283: cmp 0x8(%r12), 0xb0(%rsp); jne 0x606f615
        # breaks out of the iterator loop to the map merge as soon as
        # the parsed sequence differs from the snapshot's first_seq.
        if seq != first_seq:
            break
        if suffix == FORMAT_VERSION_KEY and len(suffix) == 35:
            continue
        sequence = parse_decimal(value_view)
        # 0x606f3ff jns 0x606f4c7 and 0x606f610 jmp 0x606f4c7 both land on
        # 0x606f4d4 mov %rax,0x40(%rbp), unconditionally overwriting the
        # node's value on duplicate keys (std::map::operator[]).
        lower_bound_position(list(local), suffix)
        local[suffix] = sequence
    node.entries = local
    node.released = True
    return node


def wrapper_refresh(node, source_bound, entries):
    """Type B slot 3 (0x606f920): insert(node, 1+*(node+0x8),
    *(node+0x18))."""
    # 1 + *(node+0x8) wraps at qword width.
    return insert(node, (1 + _qword(_field(node.fields, "bound"))) & MAX_U64,
                  _qword(_field(node.fields, "upper")), source_bound, entries)


def slot3_a_refresh(node, lower, upper, source_tree):
    """Type A slot 3 (0x606c6b0): node_init(node, 1+*(node+0x8),
    *(node+0x18))."""
    return node_init(node, (1 + _qword(_field(node.fields, "bound"))) & MAX_U64,
                     _qword(_field(node.fields, "upper")), source_tree)


def caller_build(owner, source, lower, upper, slot, source_tree=None,
                 source_bound=0, entries=None):
    """0x5d4cc80: build the snapshot node and hand it off.
    `source` is None when the source object is absent; `slot`
    is a dict with a 'node' key (the snapshot slot, r8). When
    the slot itself is None the InvalidArgument Status is
    returned. Returns (status, node_or_None)."""
    if _is_null_qword(slot):
        return Status(INVALID_ARGUMENT, 0, NOT_PREALLOCATED_MSG), None
    if type(owner) is not dict or type(slot) is not dict \
            or set(slot) != {"node"} or any(
                type(key) is not str for key in slot):
        raise ValueError("owner/slot must be exact dicts, slot keyed by node")
    # The slot-7 header copy stores into the owner at the end;
    # refuse respelled owner store keys before building or
    # replacing anything.
    for name in ("header_u32", "header_u16", "header_ptr"):
        _check_store_key(owner, name)
    old = _field(slot, "node")
    if not _is_null_qword(old) and type(old) is not SnapshotNode:
        raise ValueError("replaced node must be an exact SnapshotNode")
    # 0x5d4cc80: test %reg,%reg treats 64-bit zero source pointer qwords as null.
    if _is_null_qword(source):
        flag_nonzero = False
    elif type(source) is not dict:
        raise ValueError("source must be an exact dict or None")
    else:
        # The selector is the flag byte at source +0x4c9: a bool
        # spelling aliases 1 and a wide spelling such as 0x100
        # reads as byte zero, not as a nonzero flag.
        flag = _optional_field(source, "flag_4c9", 0)
        if type(flag) is not int:
            raise ValueError("flag_4c9 must be an exact integer")
        flag_nonzero = (flag & 0xFF) != 0
    node_type = "B" if flag_nonzero else "A"
    node = SnapshotNode(node_type, source, lower, upper)
    if not flag_nonzero:
        node_init(node, lower, upper, source_tree or [])
    else:
        insert(node, lower, upper, source_bound, entries or [])
    slot["node"] = node
    if not _is_null_qword(old):
        old.deleting_delete()
    node.slot7_copy_header(owner)
    return Status(), node
