"""Node #115 0x48-byte tree assign: 0x5d4e140 with its rebuilder 0x5d4de20
and the leftover teardown 0x5d4cba0.

RE-001 work item. Transliteration of the three routines, stated literally.

Node layout (0x48 bytes):
  +0x00 tag (dword), +0x08 link, +0x10 next sibling, +0x18 first child,
  +0x20/+0x28/+0x30 string, +0x38 never read or written by this
  component, +0x40 extra qword.
A string is inline exactly when its pointer equals its own capacity
slot address; a heap string is freed as delete(ptr, capacity + 1).
The builder 0x5d4a6a0 (open PR #2409) copies length bytes and stores
them inline when the length is at most 15, else in a fresh heap
buffer; the model records a heap string's capacity as its length,
so its delete size is length + 1.

Container (header embedded at dst+0x08):
  +0x10 root, +0x18 last node of the root's +0x10 walk,
  +0x20 last node of the root's +0x18 walk, +0x28 node count.
A fresh root's link is the header address; an empty tree has root 0
and +0x18/+0x20 both equal to the header address.

Assign 0x5d4e140, end to end:
  1. Self-assign (dst is src) returns with no effect.
  2. The old tree is detached into a stack pool pair: pool[0] is the
     old root, pool[1] is the old +0x20 node's +0x10 successor when
     that successor exists, else the old +0x20 node itself; the old
     root's link is cleared. The destination is reset to empty.
  3. When the source root exists, the rebuilder rebuilds it into the
     destination, reusing pool nodes while the pool lasts and
     allocating fresh 0x48-byte nodes after it runs dry. The
     destination's +0x10/+0x18/+0x20/+0x28 are then set from the
     rebuilt root and the source count.
  4. Whatever pool nodes remain are destroyed from pool[0] by the
     0x5d4cba0 teardown: per node, the +0x18 child subtree is torn
     down first, then the string is disposed, then the node is
     deleted with size 0x48, advancing to the +0x10 successor
     loaded before the node's own deletes.
  Observed consequence, stated plainly: a simple-case pop clears
  the new pool head's +0x10 link, and a splice-case pop clears
  the spliced node's +0x18 link. A node reachable only through
  a cleared link is then neither reused nor destroyed: it is
  orphaned by the binary's own cuts. Concretely, an old root
  whose first child has siblings A -> B -> C, assigned a
  single-node source, reuses B, destroys A and the root, and
  orphans C, because the new node's +0x10 is cleared on reuse
  and the leftover walk never reaches C. The model reproduces
  this exactly as the branch code dictates; it is a property
  of the target's assign, not a modeling choice.

Rebuilder 0x5d4de20 (src, link, pool) -> node, end to end:
  * A pool node is taken by _pop below, or a fresh node is
    allocated when the pool is empty. A reused node's old string
    is disposed and rebuilt from the source node. The tag and the
    +0x40 qword are copied, link is the link argument, next and
    child start as 0. The +0x38 slot is never touched: a reused
    node keeps its old value, a fresh node leaves it unspecified
    (modelled as None).
  * The source's child subtree is rebuilt recursively and stored
    at the new node's +0x18.
  * Each source sibling is then rebuilt the same way: its link is
    the previous rebuilt sibling, the previous sibling's +0x10 is
    the new node, and its child subtree is rebuilt recursively.

_pop (the pool take, identical in the head and sibling paths):
  head = pool[1]; when head is 0 there is no node to take.
  nxt = head's link; pool[1] = nxt.
  When nxt is 0, pool[0] is cleared (the pool is empty).
  When nxt's child is head, the take splices: nxt's child is
  cleared; when nxt's next exists, pool[1] walks from that next
  node down its +0x18 child chain to the deepest node, and then
  to that deepest node's +0x10 successor when one exists.
  Otherwise (nxt's child is not head) nxt's +0x10 is cleared.
  The taken node is head in every case.

NOT claimed: what the trees/nodes/tags/strings denote, the
_M_create internals behind a heap string build, caller semantics
beyond the call sites, or behavior on cyclic structures (the
model raises on a repeated node in the teardown path instead of
looping forever) or on inconsistent headers.
"""

HEADER = "header"
MASK64 = (1 << 64) - 1
MASK32 = (1 << 32) - 1


def _exact(name, value, mask):
    # Tag/extra/count are native dword/qword reads: an int
    # subclass spelling can alias the mask through its own
    # __and__, so only the exact integer spells the field.
    if type(value) is not int:
        raise ValueError("%s is not an exact integer" % name)
    return value & mask


def _ptr(value):
    # Links, siblings, children and roots are tested as whole
    # qwords (test %rdi,%rdi at 0x5d4cba0 and 0x5d4e184, test
    # %rax,%rax at 0x5d4e1c3 and 0x5d4de4d), so an exact int
    # wrapping to zero is the same null pointer as None.
    if type(value) is int and value & MASK64 == 0:
        return None
    return value


def _exact_string(node):
    # The +0x20 string is modelled as exact str: a bytes/list/
    # dict spelling has a length too, and would spell the
    # inline/heap dispose size without being the string.
    if type(node.s) is not str:
        raise ValueError("node string is not an exact str")
    return node.s


def _validate_source(root):
    """Read every source tag (dword) / extra (qword) before assign
    detaches the destination, so a malformed source is refused with
    both trees untouched. The +0x38 slot is never read."""
    seen = set()
    stack = [root]
    while stack:
        node = _ptr(stack.pop())
        if node is None:
            continue
        if id(node) in seen:
            raise ValueError("cyclic source tree")
        seen.add(id(node))
        if type(node) is not Node:
            raise ValueError("source node is not an exact Node")
        _exact_string(node)
        _exact("tag", node.tag, MASK32)
        _exact("extra40", node.extra40, MASK64)
        stack.append(node.child)
        stack.append(node.next)


class Node:
    """One 0x48-byte node. ``link`` is a Node, HEADER, or None."""

    def __init__(self, label, tag=0, link=None, next_=None, child=None,
                 s="", extra40=0, raw38=None):
        self.label = label
        self.tag = tag
        self.link = link
        self.next = next_
        self.child = child
        self.s = s
        self.extra40 = extra40
        self.raw38 = raw38
        # Capacity of the string as built: inline strings carry no
        # heap buffer, so their dispose is a no-op; heap strings
        # free length + 1 bytes. The builder stores at most 15
        # bytes inline.
        self.s_inline = len(s) <= 15

    def __repr__(self):
        return "Node(%r)" % (self.label,)


class Container:
    """A tree container: root, +0x18 slot, +0x20 slot, count."""

    def __init__(self, root=None, slot18=HEADER, slot20=HEADER, count=0):
        self.root = root
        self.slot18 = slot18
        self.slot20 = slot20
        self.count = count


def _dispose(node, events):
    """Dispose one node's string (binary order: the only string)."""
    _exact_string(node)
    if not node.s_inline:
        events.append(("dispose", node.label, len(node.s) + 1))


def _build(node, src):
    """Rebuild the string from src."""
    node.s = _exact_string(src)
    node.s_inline = len(src.s) <= 15


def _pop(pool):
    """Take one node from the pool, or return None when empty."""
    if type(pool) is not list or len(pool) != 2:
        raise ValueError("pool must be an exact [root, head] list")
    head = _ptr(pool[1])
    if head is None:
        return None
    if type(head) is not Node:
        raise ValueError("pool head is not an exact Node")
    nxt = _ptr(head.link)
    if nxt is not None and type(nxt) is not Node:
        raise ValueError("pool link is not an exact Node")
    pool[1] = nxt
    if nxt is None:
        pool[0] = None
        return head
    if nxt.child is head:
        rdx = _ptr(nxt.next)
        nxt.child = None
        if rdx is None:
            return head
        rax = _ptr(rdx.child)
        pool[1] = rdx
        if rax is not None:
            while True:
                rdx = rax
                rax = _ptr(rax.child)
                if rax is None:
                    break
            pool[1] = rdx
        rax = _ptr(rdx.next)
        if rax is None:
            return head
        pool[1] = rax
        return head
    nxt.next = None
    return head


def _teardown(node, events, seen):
    """0x5d4cba0: child subtree, string dispose, delete 0x48, next."""
    if type(events) is not list or type(seen) is not set:
        raise ValueError("teardown needs an exact events list and seen set")
    # Explicit stack, not recursion on the child link: tearing
    # down a child chain a few hundred deep used to raise
    # RecursionError partway through the delete events. Frames
    # are ("walk", node) to enter a node and ("finish", node)
    # for its dispose/delete after its child subtree; the next
    # sibling is entered only after the finish frame.
    stack = [("walk", node)]
    while stack:
        kind, current = stack.pop()
        if kind == "finish":
            _dispose(current, events)
            events.append(("delete", current.label, 0x48))
            continue
        current = _ptr(current)
        if current is None:
            continue
        if type(current) is not Node:
            raise ValueError("teardown node is not an exact Node")
        if id(current) in seen:
            raise ValueError("cyclic tree")
        seen.add(id(current))
        stack.append(("walk", current.next))
        stack.append(("finish", current))
        stack.append(("walk", current.child))


def rebuilder(src, link, pool, events, counter):
    """Rebuild src's tree reusing pool nodes; return the new root."""
    if type(src) is not Node or type(events) is not list \
            or type(counter) is not list or len(counter) != 1 \
            or type(counter[0]) is not int:
        raise ValueError("rebuilder needs exact Node/events/counter shapes")
    # Explicit stack, not recursion on the child link: rebuilding
    # a child chain a few hundred deep used to raise
    # RecursionError after assign had already detached the old
    # destination tree. Each task is (source, link, parent,
    # previous): a child head links from its parent copy, a
    # sibling from the previous copy. Pushing the sibling task
    # before the child task keeps the pool/alloc order head,
    # child subtree, then siblings, exactly as the recursion did.
    root = None
    stack = [(src, link, None, None)]
    while stack:
        source, link_value, parent, previous = stack.pop()
        if parent is not None and type(source) is not Node:
            raise ValueError("rebuilder needs exact Node/events/counter shapes")
        node = _pop(pool)
        if node is None:
            node = Node("fresh%d" % counter[0])
            counter[0] += 1
            events.append(("alloc", node.label, 0x48))
            _build(node, source)
        else:
            _dispose(node, events)
            _build(node, source)
        node.tag = _exact("tag", source.tag, MASK32)
        node.extra40 = _exact("extra40", source.extra40, MASK64)
        node.link = link_value
        node.next = None
        node.child = None
        if parent is not None:
            parent.child = node
        if previous is not None:
            previous.next = node
        if root is None:
            root = node
        next_source = _ptr(source.next)
        if next_source is not None:
            stack.append((next_source, node, None, node))
        child_source = _ptr(source.child)
        if child_source is not None:
            stack.append((child_source, node, node, None))
    return root

def assign(dst, src, events):
    """Assign src's tree into dst, reusing dst's old nodes."""
    if dst is src:
        return
    if type(dst) is not Container or type(src) is not Container \
            or type(events) is not list:
        raise ValueError("assign needs exact Containers and events list")
    old_root = _ptr(dst.root)
    old_last = _ptr(dst.slot20)
    src_root = _ptr(src.root)
    if old_root is not None and type(old_root) is not Node:
        raise ValueError("destination root is not an exact Node")
    if old_last is not None and old_last != HEADER \
            and type(old_last) is not Node:
        raise ValueError("destination +0x20 slot is not a Node/header")
    if src.root is not None and dst.root is not None:
        # The old destination nodes become the reuse pool while the
        # source tree is read from: a node shared by both trees would
        # be disposed/rebuilt as pool stock and then torn down as
        # leftover pool even though it is the rebuilt root. Refuse
        # any overlap before detaching either tree.
        src_ids = set()
        stack = [src.root]
        while stack:
            node = stack.pop()
            if node is None or id(node) in src_ids:
                continue
            src_ids.add(id(node))
            stack.extend([getattr(node, "child", None),
                          getattr(node, "next", None)])
        stack = [dst.root]
        seen = set()
        while stack:
            node = stack.pop()
            if node is None or id(node) in seen:
                continue
            if id(node) in src_ids:
                raise ValueError(
                    "destination and source trees share a node")
            seen.add(id(node))
            stack.extend([getattr(node, "child", None),
                          getattr(node, "next", None)])
    # Self-assign above reads nothing. Otherwise validate the source
    # fields (and the count, only when a root exists to install it
    # from) before detaching the old tree.
    count = None
    if src_root is not None:
        _validate_source(src_root)
        count = _exact("count", src.count, MASK64)
    pool = [old_root, None]
    if old_root is not None:
        if isinstance(old_last, Node):
            old_next = _ptr(old_last.next)
            pool[1] = old_next if old_next is not None else old_last
        old_root.link = None
    dst.root = None
    dst.slot18 = HEADER
    dst.slot20 = HEADER
    dst.count = 0
    if src_root is not None:
        rebuilt = rebuilder(src_root, HEADER, pool, events, [0])
        last10 = rebuilt
        while last10.next is not None:
            last10 = last10.next
        last18 = rebuilt
        while last18.child is not None:
            last18 = last18.child
        dst.root = rebuilt
        dst.slot18 = last10
        dst.slot20 = last18
        dst.count = count
    _teardown(pool[0], events, set())
