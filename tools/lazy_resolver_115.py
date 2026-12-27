"""Model of the node #115 lazy one-time resolver 0x5f074e0 and
its canonical chain-walk continuation 0x5d4b100.

The resolver pins one owner field, owner+0xcb8, the first time
it is needed. The field starts at the -1 sentinel (the low
qword of the 16-byte constant at 0x456590, installed by the
owner-tail init in #3304); the chain head sits at owner+0xc70
(the pair {*(options+0x210), *(options+0x300)} from #3304).
The resolver walks the chain linked through each node's +0x20
field, comparing each node's vtable slot 0xc0 against the
canonical resolver 0x5d4b100 (held in GOT slot 0x64ed3e8), and
calls the first non-canonical slot 0xc0 with
(bool_out, node, value_out). The callee fills the value, a
skip-cache bool, and an owned heap pointer. When the bool is
false the value is installed into owner+0xcb8 with a lock
cmpxchg against the -1 sentinel; when true nothing is
installed. The owned pointer, when present, is freed with
delete[] either way. A later call returns at once because
owner+0xcb8 is no longer -1.

The canonical continuation 0x5d4b100 is the same walk resumed
one node further down: it advances past the node it was called
on, compares eight more levels, and calls the ninth level's
slot unconditionally (which recurses into itself when that
slot is canonical too).

Chain nodes are modelled as {'slot24': callable | None,
'next': node id | None}; None means the canonical 0x5d4b100.
A slot-24 callback takes (node id, out dict) and fills out
with {'value': int, 'skip_cache': bool, 'owned': object|None}.
A null chain link where the binary would dereference it is a
model error (ValueError), matching the binary faulting.
"""

SENTINEL = 0xFFFFFFFFFFFFFFFF
RESOLVER = 0x5F074E0
CANONICAL = 0x5D4B100
ONCE_HELPER = 0x5F07490
ONCE_PREDICATE = 0x5F07300
GOT_CANONICAL_SLOT = 0x64ED3E8
CHAIN_LINK = 0x20
SLOT24 = 0xC0
CB8 = 0xCB8
C70 = 0xC70
SENTINEL_CONSTANT = 0x456590
# The 16 bytes at 0x456590: {0xffffffffffffffff, 0}.
SENTINEL_CONSTANT_BYTES = bytes.fromhex("ffffffffffffffff0000000000000000")

INLINE_LEVELS = 4
CANONICAL_LEVELS = 8


def _is_null_qword(value):
    """True for None or a zero 64-bit pointer qword (exact int, bool refused).
    0x5f075bf tests the owned pointer in %rdi with 64-bit test before _ZdaPv."""
    return value is None or (type(value) is int and (value & SENTINEL) == 0)


def _qword(value, name):
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value & SENTINEL


def _flag_byte(value, name):
    if type(value) is bool:
        return value
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return (value & 0xFF) != 0


def _exact_dict(value, name):
    # Owner/chain/node/out are the documented plain dicts: a dict
    # subclass can spell a field differently from what it holds, or
    # drop the cb8 install store.
    if type(value) is not dict:
        raise ValueError("%s must be an exact dict" % name)
    return value


def _field(record, name):
    # A str-subclass key hash/eq-matches the documented field name, so
    # plain subscript would read cb8/c70/gate/node/out fields from a
    # field stored under a key that is not the field name, including
    # when the slot callback respells an out/cb8 key while it runs.
    # Only an exact str key spells the field; missing keeps KeyError,
    # and fields on unread arms stay unread.
    _exact_dict(record, "record")
    if not any(type(key) is str and key == name for key in record):
        raise KeyError(name)
    return record[name]


def _node(chain, node_id):
    # Node ids are exact keys: a bool/float/int-subclass or
    # str-subclass id hash/eq-matches a stored node it does not name,
    # so only a key of the exact same type spells the node.
    _exact_dict(chain, "chain")
    for key, record in chain.items():
        if type(key) is type(node_id) and key == node_id:
            return _exact_dict(record, "chain node")
    raise KeyError(node_id)


def fresh_owner(chain_head=None):
    """An owner as the tail init leaves it: cb8 unresolved."""
    # SENTINEL is the unresolved mark: rebound, a fresh
    # owner started foreign-resolved.
    if globals().get("SENTINEL") != 0xFFFFFFFFFFFFFFFF:
        raise ValueError("SENTINEL constant is not pinned")
    return {"cb8": SENTINEL, "c70": chain_head,
            "c18": 0, "c60": 0, "c30": 0}


def callsite_gate(owner):
    """Whether 0x5f0e890 runs the once helper + resolver on the
    owner: *(owner+0xc18) != 0, and not (*(owner+0xc60) != 0
    and *(owner+0x30) != 0), which takes the 0x5f0f0a7 path
    instead. The +0xc18 writer is an open unknown."""
    # Native order and widths (callsite.txt 0x5f0ef1c..0x5f0ef43):
    # the +0xc60 qword is tested first, the +0x30 flag is a single
    # byte (cmpb), and only when that pair does not divert to
    # 0x5f0f0a7 is the +0xc18 qword loaded and tested. A c30
    # spelling of 0x100 is therefore the clear byte 0, and the
    # divert arm never reads c18.
    if _qword(_field(owner, "c60"), "c60") != 0 and \
            _flag_byte(_field(owner, "c30"), "c30"):
        return False
    return _qword(_field(owner, "c18"), "c18") != 0


def _call_slot(chain, node_id, out, invoked):
    """Invoke one node's slot 0xc0; record the invocation."""
    if type(invoked) is not list:
        raise ValueError("invoked must be an exact list")
    slot = _field(_node(chain, node_id), "slot24")
    if slot is None:
        raise ValueError("canonical slot called directly")
    if not callable(slot):
        raise ValueError("slot24 must be callable or None")
    invoked.append(node_id)
    slot(node_id, out)
    return out


def canonical_walk(chain, node_id, out, invoked):
    """Mirror 0x5d4b100. Advances past node_id first (the
    caller already found that node's slot canonical), then
    compares eight levels and calls the ninth unconditionally,
    recursing when that slot is canonical too."""
    node = _field(_node(chain, node_id), "next")
    if node is None:
        raise ValueError("null chain link in canonical walk")
    for _level in range(CANONICAL_LEVELS):
        if _field(_node(chain, node), "slot24") is not None:
            return _call_slot(chain, node, out, invoked)
        node = _field(_node(chain, node), "next")
        if node is None:
            raise ValueError("null chain link in canonical walk")
    if _field(_node(chain, node), "slot24") is not None:
        return _call_slot(chain, node, out, invoked)
    return canonical_walk(chain, node, out, invoked)


def resolve(owner, chain, invoked=None, lock=None):
    """Mirror 0x5f074e0. Returns (installed, freed) where
    installed is True when the value was cmpxchg-installed
    into owner+0xcb8, and freed lists the owned pointers the
    resolver released with delete[]. Already-resolved owners
    return at once with no slot invoked. The optional lock
    serialises only the check-and-install, mirroring the
    binary's atomic lock cmpxchg: two racing resolvers may
    both run the slot call, but exactly one installs."""
    # Sentinel/levels/routines are pinned: rebound, the
    # walk resolved at foreign levels.
    if globals().get("SENTINEL") != 0xFFFFFFFFFFFFFFFF or \
            globals().get("INLINE_LEVELS") != 4 or \
            globals().get("CANONICAL_LEVELS") != 8 or \
            globals().get("RESOLVER") != 0x5F074E0 or \
            globals().get("CANONICAL") != 0x5D4B100 or \
            globals().get("CHAIN_LINK") != 0x20:
        raise ValueError("lazy resolver constants are not pinned")
    if invoked is None:
        invoked = []
    if _qword(_field(owner, "cb8"), "cb8") != SENTINEL:
        return (False, [])
    head = _field(owner, "c70")
    if head is None:
        raise ValueError("null chain head with unresolved cb8")
    out = {"value": 0, "skip_cache": False, "owned": None}
    node = head
    called = False
    for _level in range(INLINE_LEVELS):
        if _field(_node(chain, node), "slot24") is not None:
            _call_slot(chain, node, out, invoked)
            called = True
            break
        node = _field(_node(chain, node), "next")
        if node is None:
            raise ValueError("null chain link in resolver walk")
    if not called:
        if _field(_node(chain, node), "slot24") is not None:
            _call_slot(chain, node, out, invoked)
        else:
            canonical_walk(chain, node, out, invoked)
    freed = []
    installed = False
    if not _flag_byte(_field(out, "skip_cache"), "skip-cache flag"):
        # The callee fills a native qword value; reject bool/int
        # subclasses instead of masking them into owner+0xcb8,
        # matching the exact-integer check on cb8 itself. The
        # skip-cache arm installs nothing and does not read it.
        value = _qword(_field(out, "value"), "value")
        if lock is not None:
            with lock:
                if _qword(_field(owner, "cb8"), "cb8") == SENTINEL:
                    owner["cb8"] = value
                    installed = True
        elif _qword(_field(owner, "cb8"), "cb8") == SENTINEL:
            owner["cb8"] = value
            installed = True
    owned = _field(out, "owned")
    if not _is_null_qword(owned):
        freed.append(owned)
    return (installed, freed)


def chain_depth_to_winner(chain, head):
    """Number of canonical nodes skipped before the first
    non-canonical slot, or None when the chain has no winner
    before a null link."""
    depth = 0
    node = head
    while node is not None:
        if _field(_node(chain, node), "slot24") is not None:
            return depth
        node = _field(_node(chain, node), "next")
        depth += 1
    return None


def winner_at_level(chain, head, level):
    """The node id at a 1-based chain level, or None."""
    if type(level) is not int:
        raise ValueError("level must be an exact integer")
    node = head
    for _ in range(level - 1):
        if node is None:
            return None
        node = _field(_node(chain, node), "next")
    return node
