"""Node #115 0x60-byte tree assign: 0x5d4ea90 with its rebuilder 0x5d4e6a0.

RE-001 work item. Transliteration of the two routines, stated literally.

Node layout (from open PR #2409, referenced not re-claimed):
  +0x00 tag (dword), +0x08 link, +0x10 next sibling, +0x18 first child,
  +0x20/+0x28/+0x30 string A, +0x40/+0x48/+0x50 string B.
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

Assign 0x5d4ea90, end to end:
  1. Self-assign (dst is src) returns with no effect.
  2. The old tree is detached into a stack pool pair: pool[0] is the
     old root, pool[1] is the old +0x20 node's +0x10 successor when
     that successor exists, else the old +0x20 node itself; the old
     root's link is cleared. The destination is reset to empty.
  3. When the source root exists, the rebuilder rebuilds it into the
     destination, reusing pool nodes while the pool lasts and
     allocating fresh 0x60-byte nodes after it runs dry. The
     destination's +0x10/+0x18/+0x20/+0x28 are then set from the
     rebuilt root and the source count.
  4. Whatever pool nodes remain are destroyed from pool[0]: per
     node, the +0x18 child subtree is torn down first (open PR
     #2409's teardown), then string B, then string A, then the
     node is deleted with size 0x60, advancing to the +0x10
     successor loaded before the node's own deletes.
  Observed consequence, stated plainly: a simple-case pop clears
  the new pool head's +0x10 link, and a splice-case pop clears
  the spliced node's +0x18 link. A node reachable only through
  a cleared link is then neither reused nor destroyed: it is
  orphaned by the binary's own cuts. Concretely, when the pool
  entry node has a later sibling in its chain, that later
  sibling (and any subtree under it) is orphaned as soon as the
  first pop runs; the leftover loop never reaches it because the
  entry's predecessor link was cut. The model reproduces this
  exactly as the branch code dictates; it is a property of the
  target's assign, not a modeling choice.

Rebuilder 0x5d4e6a0 (src, link, pool) -> node, end to end:
  * A pool node is taken by _pop below, or a fresh node is
    allocated when the pool is empty. A reused node's old strings
    are disposed (string B first, then string A) and both strings
    are rebuilt from the source node (string A first, then B).
    The tag is copied, link is the link argument, next and child
    start as 0.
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
model raises on a repeated node instead of looping forever).
"""

HEADER = "header"

MASK32 = (1 << 32) - 1
MASK64 = (1 << 64) - 1


def _exact(value, name, mask=MASK64):
    # A native field read exactly: bool/float spellings never
    # alias, wide values wrap to the field width.
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value & mask


def _exact_tag(value):
    # The tag is the dword at +0x00: the rebuilder copies it with
    # mov (%rbx),%eax / mov %eax,(%r12) (0x5d4e73c, 0x5d4e759) and
    # mov 0x0(%rbp),%eax / mov %eax,(%rbx) (0x5d4e825, 0x5d4e838).
    return _exact(value, "tag", MASK32)


def _exact_str(value, name):
    if type(value) is not str:
        raise ValueError("%s must be exact text" % name)
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        raise ValueError("%s must be valid UTF-8 text" % name) \
            from None
    return value


def _byte_len(value, name="string"):
    # The builder's inline threshold and the heap delete size
    # are byte counts: len() counts characters, so a string of
    # eight 2-byte characters (16 bytes) read as inline and a
    # heap string's dispose size came out short.
    return len(_exact_str(value, name).encode("utf-8"))



def _field(obj, name):
    """Read a modelled field, refusing a deleted one cleanly."""
    # A field deleted after construction is a malformed spelling
    # like any other the model checks, not a raw AttributeError.
    # Only an exact str key in the instance dict is the stored
    # field: subscript also found a str-subclass key
    # hash-equal to count/root/slot20/label/tag/stra/strb/
    # child/next, so the source count and tree, the old
    # destination root, and the validated node fields were
    # read from a key nobody stored.
    try:
        state = object.__getattribute__(obj, "__dict__")
    except AttributeError:
        state = None
    if type(state) is dict:
        for key in state:
            if type(key) is str and key == name:
                return state[key]
    raise ValueError("%s is missing field %r" % (type(obj).__name__, name))


def _ptr(obj, name):
    """Read a pointer field; a zero qword is null, like None."""
    # Every link/next/child/root is tested as a whole qword
    # (test %rbx,%rbx at 0x5d4ead6, test %rdi,%rdi at 0x5d4e75d,
    # test %rax,%rax at 0x5d4e6cd).
    value = _field(obj, name)
    if type(value) is int and value & MASK64 == 0:
        return None
    return value


class Node:
    """One 0x60-byte node. ``link`` is a Node, HEADER, or None."""

    def __init__(self, label, tag=0, link=None, next_=None, child=None,
                 stra="", strb=""):
        self.label = _exact_str(label, "label")
        self.tag = _exact_tag(tag)
        self.link = link
        self.next = next_
        self.child = child
        self.stra = _exact_str(stra, "string A")
        self.strb = _exact_str(strb, "string B")
        # Capacity of each string as built: inline strings carry no
        # heap buffer, so their dispose is a no-op; heap strings
        # free length + 1 bytes. The builder stores at most 15
        # bytes inline.
        self.stra_inline = _byte_len(stra, "string A") <= 15
        self.strb_inline = _byte_len(strb, "string B") <= 15

    def __repr__(self):
        return "Node(%r)" % (self.label,)


class Container:
    """A tree container: root, +0x18 slot, +0x20 slot, count."""

    def __init__(self, root=None, slot18=HEADER, slot20=HEADER, count=0):
        self.root = root
        self.slot18 = slot18
        self.slot20 = slot20
        self.count = _exact(count, "count")


def _dispose(node, events):
    """Dispose one node's strings, B first then A (binary order)."""
    if not _field(node, "strb_inline"):
        events.append(("dispose", _field(node, "label"), "B",
                       _byte_len(_field(node, "strb"),
                                 "string B") + 1))
    if not _field(node, "stra_inline"):
        events.append(("dispose", _field(node, "label"), "A",
                       _byte_len(_field(node, "stra"),
                                 "string A") + 1))


def _build(node, src):
    """Rebuild both strings from src (A first, then B)."""
    # Validate both source strings/tag before disposing/building
    # is the caller's job; re-read them exactly here too.
    stra = _exact_str(_field(src, "stra"), "string A")
    strb = _exact_str(_field(src, "strb"), "string B")
    _exact_tag(_field(src, "tag"))
    node.stra = stra
    node.stra_inline = _byte_len(stra, "string A") <= 15
    node.strb = strb
    node.strb_inline = _byte_len(strb, "string B") <= 15


def _pop(pool):
    """Take one node from the pool, or return None when empty."""
    head = pool[1]
    if head is None:
        return None
    nxt = _ptr(head, "link")
    pool[1] = nxt
    if nxt is None:
        pool[0] = None
        return head
    if _ptr(nxt, "child") is head:
        rdx = _ptr(nxt, "next")
        nxt.child = None
        if rdx is None:
            return head
        rax = _ptr(rdx, "child")
        pool[1] = rdx
        if rax is not None:
            while True:
                rdx = rax
                rax = _ptr(rax, "child")
                if rax is None:
                    break
            pool[1] = rdx
        rax = _ptr(rdx, "next")
        if rax is None:
            return head
        pool[1] = rax
        return head
    nxt.next = None
    return head


def _teardown(node, events, seen):
    """Open PR #2409's teardown: child, B, A, delete 0x60, next."""
    # Explicit stack, not recursion on the child link: a child
    # chain a few hundred deep used to raise RecursionError
    # partway through the delete events. Frames are ("walk",
    # node) to enter a node and ("finish", node) for its
    # dispose/delete after its child subtree; the next sibling
    # is entered only after the finish frame.
    stack = [("walk", node)]
    while stack:
        kind, current = stack.pop()
        if kind == "finish":
            _dispose(current, events)
            events.append(("delete", _field(current, "label"), 0x60))
            continue
        if current is None:
            continue
        if id(current) in seen:
            raise ValueError("cyclic tree")
        seen.add(id(current))
        stack.append(("walk", _ptr(current, "next")))
        stack.append(("finish", current))
        stack.append(("walk", _ptr(current, "child")))


def _validate_tree(node, seen=None):
    # Whole-tree exactness before any pool node is disposed. One
    # shared seen set: a node reachable twice (cycle or DAG) is
    # refused, as a tree node carries a single link.
    seen = set() if seen is None else seen
    # Explicit stack, not recursion on the child link: validating
    # a child chain a few hundred deep used to raise
    # RecursionError instead of the exactness verdict. Pushing
    # the next sibling before the child keeps the original
    # node, child subtree, sibling validation order.
    stack = [node]
    while stack:
        current = stack.pop()
        if current is None:
            continue
        if id(current) in seen:
            raise ValueError("cyclic tree")
        seen.add(id(current))
        _exact_str(_field(current, "label"), "label")
        _exact_tag(_field(current, "tag"))
        _exact_str(_field(current, "stra"), "string A")
        _exact_str(_field(current, "strb"), "string B")
        stack.append(_ptr(current, "next"))
        stack.append(_ptr(current, "child"))


def rebuilder(src, link, pool, events, counter):
    """Rebuild src's tree reusing pool nodes; return the new root."""
    # The pool/counter/events shapes are read and mutated below:
    # refuse a non-list spelling before any pool node is popped
    # or disposed, not when the first event append crashes.
    if type(events) is not list:
        raise ValueError("events must be an exact list")
    if type(pool) is not list or len(pool) != 2:
        raise ValueError("pool must be an exact [head, entry] list")
    if type(counter) is not list or len(counter) != 1:
        raise ValueError("counter must be an exact one-element list")
    _validate_tree(src)
    if type(counter[0]) is not int or counter[0] < 0:
        raise ValueError("counter must be an exact count")
    # Explicit stack, not recursion on the child link: rebuilding
    # a child chain a few hundred deep used to raise
    # RecursionError after assign had already detached the old
    # destination tree. The whole source was validated above, so
    # the per-subtree revalidation the recursion performed could
    # only repeat the same verdict. Each task is (source, link,
    # parent, previous): a child head links from its parent
    # copy, a sibling from the previous copy. Pushing the sibling
    # task before the child task keeps the pool/alloc order
    # head, child subtree, then siblings.
    root = None
    stack = [(src, link, None, None)]
    while stack:
        source, link_value, parent, previous = stack.pop()
        node = _pop(pool)
        if node is None:
            node = Node("fresh%d" % counter[0])
            counter[0] += 1
            events.append(("alloc", _field(node, "label"), 0x60))
            _build(node, source)
        else:
            _dispose(node, events)
            _build(node, source)
        node.tag = _exact_tag(_field(source, "tag"))
        node.link = link_value
        node.next = None
        node.child = None
        if parent is not None:
            parent.child = node
        if previous is not None:
            previous.next = node
        if root is None:
            root = node
        next_source = _ptr(source, "next")
        if next_source is not None:
            stack.append((next_source, node, None, node))
        child_source = _ptr(source, "child")
        if child_source is not None:
            stack.append((child_source, node, node, None))
    return root

def assign(dst, src, events):
    """Assign src's tree into dst, reusing dst's old nodes."""
    if dst is src:
        return
    # Exact containers and an exact events list, refused before
    # dst is cleared: a tuple/str/None events used to crash on
    # the first append only after dst was reset to empty and
    # pool nodes had been disposed, losing the old tree.
    if type(dst) is not Container or type(src) is not Container:
        raise ValueError("dst and src must be exact Containers")
    if type(events) is not list:
        raise ValueError("events must be an exact list")
    # Count is a qword and the whole source tree is validated,
    # both before dst is cleared: a refused assign (bad count,
    # bad nested tag/string/label, cycle) leaves dst untouched.
    src_count = _exact(_field(src, "count"), "count")
    src_root = _ptr(src, "root")
    _validate_tree(src_root)
    old_root = _ptr(dst, "root")
    old_last = _ptr(dst, "slot20")
    pool = [old_root, None]
    if old_root is None:
        pool = [None, None]
        dst.root = None
        dst.slot18 = HEADER
        dst.slot20 = HEADER
        dst.count = 0
        if src_root is not None:
            rebuilt = rebuilder(src_root, HEADER, pool, events, [0])
            last10 = rebuilt
            while _ptr(last10, "next") is not None:
                last10 = _ptr(last10, "next")
            last18 = rebuilt
            while _ptr(last18, "child") is not None:
                last18 = _ptr(last18, "child")
            dst.root = rebuilt
            dst.slot18 = last10
            dst.slot20 = last18
            dst.count = src_count
        return
    if isinstance(old_last, Node):
        old_next = _ptr(old_last, "next")
        pool[1] = old_next if old_next is not None else old_last
    else:
        pool[1] = None
    old_root.link = None
    dst.root = None
    dst.slot18 = HEADER
    dst.slot20 = HEADER
    dst.count = 0
    if src_root is not None:
        rebuilt = rebuilder(src_root, HEADER, pool, events, [0])
        last10 = rebuilt
        while _ptr(last10, "next") is not None:
            last10 = _ptr(last10, "next")
        last18 = rebuilt
        while _ptr(last18, "child") is not None:
            last18 = _ptr(last18, "child")
        dst.root = rebuilt
        dst.slot18 = last10
        dst.slot20 = last18
        dst.count = src_count
    node = pool[0]
    seen = set()
    while node is not None:
        nxt = _ptr(node, "next")
        _teardown(_ptr(node, "child"), events, seen)
        _dispose(node, events)
        events.append(("delete", _field(node, "label"), 0x60))
        node = nxt
