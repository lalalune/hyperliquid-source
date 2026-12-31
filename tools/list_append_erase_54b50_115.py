"""Model of node #115 routines 0x5d54b50 (list append) and 0x5d54ba0
(list erase by handle).

Layout (records.json):
  holder list sentinel next +0x1260, prev +0x1268, size +0x1270;
  node next +0x00, prev +0x08, value +0x10, 0x18 bytes total;
  value source [[holder + 0x68] + 0xd8] — the value itself is a model
  input, since its type is not pinned.
  A handle slot holds None or a cell; a cell holds one node.

append(holder) reproduces 0x5d54b50: allocate a node holding the
source value, hook it immediately before the sentinel (the back of
the list), increment the size, and return the new node (the
sentinel's prev slot after the hook).
erase(holder, slot) reproduces 0x5d54ba0: a null slot is a no-op;
otherwise decrement the size, unhook and free the node with the
sized delete size 0x18, zero the slot, and free the cell with the
sized delete size 8.
Returns (frees) where frees is a list of ("node", 0x18) /
("cell", 8) entries in binary order.
"""

NODE_SIZE = 0x18
CELL_SIZE = 8
MASK64 = (1 << 64) - 1


def _qword(name, value):
    """Read the +0x1270 size field at native qword width."""
    # Exact int only: an int subclass can override __and__ so the
    # qword masking returns a size nobody stored.
    if type(value) is not int:
        raise ValueError("%s is not a qword" % name)
    return value & MASK64


def _field(obj, name, label):
    """Read a modelled field, refusing a deleted one cleanly."""
    # A field deleted after construction is a malformed spelling
    # like any other the model checks, not a raw AttributeError.
    # Only an exact str key in the instance dict is the stored
    # field: subscript also found a str-subclass key
    # hash-equal to sentinel/size/source_value/prev/next/
    # cell/node, so the append hook, the size count, and
    # the erase unhook were read from a key nobody stored.
    try:
        state = object.__getattribute__(obj, "__dict__")
    except AttributeError:
        state = None
    if type(state) is dict:
        for key in state:
            if type(key) is str and key == name:
                return state[key]
    raise ValueError("%s is missing field %s" % (label, name))


class Node:
    """One list node: next/prev links plus one 8-byte value."""

    def __init__(self, value):
        self.next = None
        self.prev = None
        self.value = value
        self.freed = False


class Holder:
    """The holder's list: a sentinel node plus a size count."""

    def __init__(self, source_value):
        self.sentinel = Node(None)
        self.sentinel.next = self.sentinel
        self.sentinel.prev = self.sentinel
        self.size = 0
        self.source_value = source_value

    def values(self):
        """Values in list order (sentinel excluded)."""
        out = []
        cur = self.sentinel.next
        while cur is not self.sentinel:
            out.append(cur.value)
            cur = cur.next
        return out

    def check_links(self):
        """Doubly-linked consistency, sentinel included."""
        cur = self.sentinel
        size = _qword("size", self.size)
        seen = 0
        while True:
            assert cur.next.prev is cur, "next/prev link broken"
            assert cur.prev.next is cur, "prev/next link broken"
            cur = cur.next
            seen += 1
            if cur is self.sentinel:
                break
        assert seen <= size + 1, "list longer than size"
        assert seen == size + 1, "size disagrees with list length"


class Cell:
    """One 8-byte handle cell holding a node pointer."""

    def __init__(self, node):
        self.node = node
        self.freed = False


class Slot:
    """A handle slot: None or a Cell."""

    def __init__(self):
        self.cell = None


def append(holder):
    """Append the source value; return the new node."""
    # The holder, sentinel and tail are the exact model objects:
    # a subclass can spell the size/source reads or drop the link
    # stores through property overrides, hooking a node nobody
    # stored. Refuse before any link is touched.
    if type(holder) is not Holder:
        raise ValueError("holder must be an exact Holder")
    sentinel = _field(holder, "sentinel", "holder")
    if type(sentinel) is not Node:
        raise ValueError("holder must be an exact Holder")
    size = _qword("size", _field(holder, "size", "holder"))
    node = Node(_field(holder, "source_value", "holder"))
    tail = _field(sentinel, "prev", "sentinel")
    if type(tail) is not Node:
        raise ValueError("sentinel prev must be an exact Node")
    node.next = sentinel
    node.prev = tail
    tail.next = node
    sentinel.prev = node
    holder.size = (size + 1) & MASK64
    # The routine returns [holder + 0x1268] after the hook, which is
    # the sentinel's prev slot: the new node.
    assert sentinel.prev is node
    return node


def _is_null_qword(value):
    # 0x5d54ba7 / 0x5d54bdf: test %rax,%rax and test %rdi,%rdi treat 64-bit zero pointers as null.
    return value is None or (type(value) is int and (value & MASK64) == 0)


def install_handle(slot, node):
    """Caller fragment (observed at 0x5d6b634): store the append
    return into a fresh cell and the cell into the slot, freeing the
    slot's previous cell with the sized delete size 8. Returns the
    list of frees for the replaced cell."""
    if type(slot) is not Slot:
        raise ValueError("slot must be an exact Slot")
    old = _field(slot, "cell", "slot")
    # Validate before replacing: a non-Cell old value would take
    # the freed flag after the slot already points at the new
    # cell, leaving a half-installed handle. Subclasses spell
    # the cell/node reads and can drop the freed-flag store.
    if not _is_null_qword(old) and type(old) is not Cell:
        raise ValueError("slot must hold None or an exact Cell")
    if type(node) is not Node:
        raise ValueError("handle must hold an exact Node")
    # The freed flags are the model's record of the sized deletes:
    # installing over an already-freed cell frees it a second time,
    # and installing an already-freed node creates a handle whose
    # erase frees the node again. Refuse both before replacing.
    if not _is_null_qword(old) and _field(old, "freed", "cell") is not False:
        raise ValueError("slot cell is already freed")
    if _field(node, "freed", "node") is not False:
        raise ValueError("handle node is already freed")
    slot.cell = Cell(node)
    if _is_null_qword(old):
        return []
    old.freed = True
    return [("cell", CELL_SIZE)]


def _is_member(sentinel, node):
    # Walk this holder's own chain by identity: a node linked
    # into a different holder's list passes the reciprocal
    # prev/next check (its neighbours point back at it), so
    # membership in this list is the only thing that separates
    # it from a genuine handle. A chain that cycles without
    # reaching the sentinel, or holds a non-Node/deleted link,
    # is malformed and refuses instead of hanging the walk.
    seen = set()
    cur = _field(sentinel, "next", "sentinel")
    while cur is not sentinel:
        if type(cur) is not Node or id(cur) in seen:
            raise ValueError("handle node is not linked into the list")
        if cur is node:
            return True
        seen.add(id(cur))
        cur = _field(cur, "next", "node")
    return False


def erase(holder, slot):
    """Erase through a handle slot; return the frees in binary order."""
    if type(slot) is not Slot:
        raise ValueError("slot must be an exact Slot")
    cell = _field(slot, "cell", "slot")
    if _is_null_qword(cell):
        return []
    # Validate the handle before the size decrement: a cell
    # holding None, an unlinked node, or the sentinel itself
    # would otherwise shrink the size and then crash on the
    # unhook (or unhook the sentinel), corrupting the list.
    # The holder is only read past the null-slot arm, so that
    # no-op still never touches it. Exact shapes throughout:
    # subclasses spell the node/link reads (cell.node was read
    # twice, so a property could validate one node and unhook
    # another) and can drop the freed-flag stores.
    if type(cell) is not Cell:
        raise ValueError("slot must hold an exact Cell holding a Node")
    # A cell/node already marked freed has had its sized delete;
    # erasing through it again returns a second pair of frees for
    # the same allocations. Refuse before the size decrement.
    if _field(cell, "freed", "cell") is not False:
        raise ValueError("handle cell is already freed")
    node = _field(cell, "node", "cell")
    if type(node) is not Node or type(holder) is not Holder:
        raise ValueError("slot must hold an exact Cell holding a Node")
    if _field(node, "freed", "node") is not False:
        raise ValueError("handle node is already freed")
    sentinel = _field(holder, "sentinel", "holder")
    if type(sentinel) is not Node:
        raise ValueError("slot must hold an exact Cell holding a Node")
    prev = _field(node, "prev", "node")
    if node is sentinel or type(prev) is not Node:
        raise ValueError("handle node is not linked into the list")
    nxt = _field(node, "next", "node")
    if type(nxt) is not Node or \
            _field(prev, "next", "node") is not node or \
            _field(nxt, "prev", "node") is not node:
        raise ValueError("handle node is not linked into the list")
    # Reciprocal links alone do not prove membership: a node
    # linked into another holder's list satisfies them, and
    # erasing it through this holder emptied that other list
    # while wrapping this holder's size from 0 to 2**64 - 1.
    # Refuse before the size decrement unless this holder's
    # own chain actually contains the node.
    if not _is_member(sentinel, node):
        raise ValueError("handle node is not linked into the list")
    holder.size = (_qword("size", _field(holder, "size", "holder"))
                   - 1) & MASK64
    prev.next = nxt
    nxt.prev = prev
    node.freed = True
    frees = [("node", NODE_SIZE)]
    slot.cell = None
    cell.freed = True
    frees.append(("cell", CELL_SIZE))
    return frees
