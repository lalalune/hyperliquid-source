"""Model of the bitmap-node ctor 0x60f4a00 and its nine callers (node #115).

Pure-Python model of the pinned semantics in
research/work-items/RE-001-bitmap-node-callers-115/. Every function
mirrors one routine or one host decision from the raw objdump
excerpts; the layout constants come from the packet's records.json.

Node layout (0x48 bytes):
    +0x00/+0x08/+0x10/+0x18  arg2 struct, moved in (4 x u64)
    +0x20                   arg2+0x00 again (buffer pointer)
    +0x28                   arg2+0x08 again (buffer size)
    +0x30                   adjusted size (u32)
    +0x34                   magnitude (u32)
    +0x38                   inner 0x28-byte node, or None
    +0x40                   trailing u16 tag (u16)
"""

MOD = 0x7FFFFFFF
SEED_MULT = 0x41A7
DESCRIPTOR_LOW = 4
DESCRIPTOR_HIGH = 32  # bitmap-word divisor
INNER_SIZE = 0x28
NODE_SIZE = 0x48
SMALL_ARG_LIMIT = 3
KIND1_SMALL_LIMIT = 5
BIG_SIZE_LIMIT = 0x10000
MAX_BITMAP_WORDS = 0x1FFFFFFFFFFFFFFE


MASK64 = (1 << 64) - 1
MASK32 = (1 << 32) - 1


def _is_null_qword(value):
    return value is None or (type(value) is int and (value & MASK64) == 0)


def _exact(value, name):
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value


def _qword(value, name):
    return _exact(value, name) & MASK64


def _dword(value, name):
    return _exact(value, name) & MASK32


def _byte(value, name):
    return _exact(value, name) & 0xFF


def _u16(value, name):
    return _exact(value, name) & 0xFFFF


def _field(container, offset, name):
    # The modelled structs are plain dicts keyed by exact-int byte
    # offsets: a dict subclass spells fields through __getitem__
    # (a live slot/arg2 the struct never held), float/bool keys
    # alias an offset by equality (0.0 == 0), and a missing field
    # crashed raw with KeyError instead of refusing. Only the
    # field on the arm being read is required.
    if type(container) is not dict:
        raise ValueError("%s must be an exact dict" % name)
    for key in container:
        if type(key) is int and key == offset:
            return container[key]
    raise ValueError("%s is missing field %#x" % (name, offset))


def seed_advance(seed):
    """Shared LCG fold from the ctor: seed = seed * 0x41a7 folded mod
    0x7fffffff (see the 0x60f4b2a..0x60f4b54 sequence)."""
    # The seed global is loaded as a dword (mov (%rax),%edx, 0x60f4b2f).
    prod = (_dword(seed, "seed") * SEED_MULT) & MASK64
    total = (prod & MOD) + ((prod >> 31) & 0xFFFFFFFF)
    if total & 0x80000000:
        total = (total - MOD) & 0xFFFFFFFF
    return total & 0xFFFFFFFF


def shift_for_count(count):
    """Inner +0x10 byte: floor(log2(count >> 1)) + 1 when count >= 2,
    else 0."""
    count = _qword(count, "count")
    if count < 2:
        return 0
    return (count >> 1).bit_length()


def bitmap_words(adjusted_size, shift):
    """Number of u32 bitmap words: ((size - 1) >> shift) / 32 + 1.

    The ctor zero-extends the u32 adjusted size into r13
    (``mov 0x30(%rbx),%r13d`` at 0x60f4b12) and computes
    ``lea -1(%r13),%rax; shr %cl,%rax; div %rcx`` at
    0x60f4b73..0x60f4b7f, so the subtraction wraps at 64 bits:
    an adjusted size of 0 (reachable when size == 4*mag + 4 on
    the kind-0 path) gives the huge unsigned word count below,
    not the empty bitmap a signed Python ``-1 >> shift`` yields.
    """
    adjusted_size = _dword(adjusted_size, "adjusted size")
    # 0x60f4b79 shifts a qword by %cl: the count is taken mod 64.
    shift = _byte(shift, "shift") & 0x3F
    return (((adjusted_size - 1) & MASK64) >> shift) // DESCRIPTOR_HIGH + 1


def magnitude(trailing_u32, size):
    """0x60f4840: trailing u32 & 0x7fffffff when size <= 0x10000,
    else the raw trailing u32."""
    trailing_u32 = _dword(trailing_u32, "trailing u32")
    if _qword(size, "size") > BIG_SIZE_LIMIT:
        return trailing_u32
    return trailing_u32 & MOD


def kind(trailing_u32, size):
    """0x60f48a0: sign bit of the trailing u32 when size <= 0x10000,
    else 0."""
    trailing_u32 = _dword(trailing_u32, "trailing u32")
    if _qword(size, "size") > BIG_SIZE_LIMIT:
        return 0
    return (trailing_u32 >> 31) & 1


def split_value(value):
    """0x612ceb0: (value >> 31, value & 0x7fffffff)."""
    value = _dword(value, "value")
    return ((value >> 31) & 1, value & MOD)


def trailing_u16(src, length):
    """0x612ce30: T = *(u16)(src + length - 2); returns (T, length - 2 - T)."""
    # The load reads the last two bytes of an exact byte buffer:
    # a list of wide ints spells a T above 0xffff no u16 load can
    # return, a bytes subclass can lie through __getitem__, and a
    # length below 2 (or past the buffer) wraps Python negative
    # indexing onto bytes the native load never touches instead
    # of refusing. Bool/float lengths alias no native length.
    if type(src) not in (bytes, bytearray):
        raise ValueError("src must be exact bytes")
    if type(length) is not int or not 2 <= length <= len(src):
        raise ValueError("length must name two trailing bytes")
    t = src[length - 2] | (src[length - 1] << 8)
    return t, (length - 2 - t) & 0xFFFF


class BitmapNode:
    """A 0x48-byte bitmap node as the ctor leaves it."""

    def __init__(self):
        self.buf = None       # +0x20
        self.size = 0         # +0x28
        self.adj = 0          # +0x30 (u32)
        self.mag = 0          # +0x34 (u32)
        self.inner = None     # +0x38
        self.tag = 0          # +0x40 (u16)
        self.arg0 = 0         # +0x00
        self.arg8 = 0         # +0x08
        self.arg10 = 0        # +0x10
        self.arg18 = 0        # +0x18

    def __repr__(self):
        return ("BitmapNode(buf=%r size=%#x adj=%#x mag=%#x "
                "inner=%r tag=%#x)" % (self.buf, self.size, self.adj,
                                       self.mag, self.inner, self.tag))


class InnerNode:
    """The 0x28-byte inner node the ctor allocates for a bitmap."""

    def __init__(self, descriptor_low, descriptor_high, arg4, seed_mod,
                 shift, bitmap):
        self.descriptor = (descriptor_low, descriptor_high)
        self.bitmap = bitmap      # list of u32, zeroed
        self.shift = shift        # +0x10 byte
        self.arg4 = arg4          # +0x18
        self.seed_mod = seed_mod  # +0x20

    def __repr__(self):
        return ("InnerNode(shift=%d words=%d seed_mod=%d)"
                % (self.shift, len(self.bitmap), self.seed_mod))


def ctor(arg2, count, arg4, seed, trailing_u32, tag=None, observer=None):
    """The bitmap-node ctor 0x60f4a00.

    arg2: dict with keys 0x00/0x08/0x10/0x18 (the 0x20-byte struct).
    trailing_u32: the trailing u32 of the buffer (buffer + size - 4),
    supplied by the caller of this model (the binary reads it from
    the buffer itself).
    tag: the trailing u16 tag T, required only on the kind-1-large
    path (the binary reads it from the buffer tail at
    buffer + (u16)(arg2+0x08 - 4) - 2).
    observer: optional callable(arg4, 0x57, adjusted_size) modelling
    the *(arg4 vtable + 0xb0) call.
    Returns (node, new_seed, moved_from_arg2). The moved-from arg2 has
    +0x18 cleared; the caller keeps the rest.
    """
    arg2 = {offset: _qword(_field(arg2, offset, "arg2"),
                           "arg2 field %#x" % offset)
            for offset in (0x00, 0x08, 0x10, 0x18)}
    node = BitmapNode()
    node.arg0 = arg2[0x00]
    node.arg8 = arg2[0x08]
    node.arg10 = arg2[0x10]
    node.arg18 = arg2[0x18]
    node.buf = arg2[0x00]
    node.size = arg2[0x08]
    moved_from = dict(arg2)
    moved_from[0x18] = 0

    if arg2[0x08] <= SMALL_ARG_LIMIT:
        node.size = 0
        return node, seed, moved_from

    node.mag = magnitude(trailing_u32, node.size)
    k = kind(trailing_u32, node.size)

    if k == 0:
        size32 = (node.size - (4 * node.mag + 4)) & 0xFFFFFFFF
        node.adj = size32
        if (node.size - 4) & 0xFFFFFFFFFFFFFFFF < size32:
            node.size = 0
    elif k == 1:
        if node.size <= KIND1_SMALL_LIMIT:
            node.size = 0
        else:
            if tag is None:
                raise ValueError(
                    "kind-1-large needs the trailing u16 tag")
            tag = _u16(tag, "trailing tag")
            length = (arg2[0x08] - 4) & 0xFFFF
            out = (length - 2 - tag) & 0xFFFF
            node.tag = tag
            # 0x60f4c84 scales the magnitude with a 32-bit lea, so
            # 4*mag wraps before both the subtraction and the jb.
            scaled = (4 * node.mag) & MASK32
            node.adj = (out - scaled) & MASK32
            if out < scaled:
                node.size = 0
    else:
        node.size = 0
        return node, seed, moved_from

    new_seed = _allocate_bitmap(node, count, arg4, seed, observer)
    return node, new_seed, moved_from


def ctor_with_tag(arg2, count, arg4, seed, trailing_u32, tag,
                  observer=None):
    """Ctor variant for the kind-1-large path, where the trailing u16
    tag T is supplied explicitly. Same as ctor(..., tag=tag)."""
    return ctor(arg2, count, arg4, seed, trailing_u32, tag=tag,
                observer=observer)


def _allocate_bitmap(node, count, arg4, seed, observer):
    """The bitmap-allocation tail of the ctor (0x60f4aed onward).
    Returns the (possibly advanced) seed; the node is mutated in
    place. Returns the seed unchanged when no bitmap is built."""
    count = _qword(count, "count")
    if count == 0:
        return seed
    arg4 = _qword(arg4, "arg4")
    if arg4 == 0 or node.size == 0:
        return seed
    # 0x60f4aed tests and 0x60f4b60 shifts all 64 bits of the count, but
    # the seed is reduced by a 32-bit div %r12d (0x60f4b5a): only the
    # low dword divides, and a zero low dword faults (#DE).
    divisor = count & MASK32
    if divisor == 0:
        raise ValueError("count low dword is zero: div %r12d faults")
    new_seed = seed_advance(seed)
    shift = shift_for_count(count)
    words = bitmap_words(node.adj, shift)
    if words > MAX_BITMAP_WORDS:
        raise ValueError("bitmap too large: %d words" % words)
    inner = InnerNode(DESCRIPTOR_LOW, DESCRIPTOR_HIGH, arg4,
                      new_seed % divisor, shift, [0] * words)
    if observer is not None:
        observer(arg4, 0x57, node.adj)
    node.inner = inner
    return new_seed


def dtor_actions(node):
    if type(node) is not BitmapNode:
        raise ValueError("dtor_actions requires an exact BitmapNode")
    """The dtor 0x60f4900: which allocations it frees, in order.
    Returns a list of ("delete_array", ptr) / ("delete_sized", ptr, size)
    / ("vtable_call", slot, obj) actions."""
    actions = []
    # The inner slot holds an InnerNode or a null qword: any
    # other spelling (a bare int pointer, a duck object, a
    # deleted slot) crashed raw with AttributeError on
    # .bitmap instead of refusing like the exact-node gate
    # above, and a non-list bitmap was still reported as a
    # delete_array of an array nobody stored.
    try:
        inner = node.inner
    except AttributeError:
        raise ValueError(
            "dtor_actions requires an exact BitmapNode") from None
    if not _is_null_qword(inner):
        if type(inner) is not InnerNode:
            raise ValueError("inner must be an exact InnerNode")
        try:
            bitmap = inner.bitmap
        except AttributeError:
            raise ValueError(
                "inner is missing its bitmap") from None
        if not _is_null_qword(bitmap) and type(bitmap) is not list:
            raise ValueError("inner bitmap must be an exact list")
        if not _is_null_qword(bitmap):
            actions.append(("delete_array", "inner+0x08"))
        actions.append(("delete_sized", "inner", INNER_SIZE))
    if _qword(node.arg18, "arg18") != 0:
        if _qword(node.arg10, "arg10") != 0:
            actions.append(("vtable_call", 0xA0, "node+0x10"))
        else:
            actions.append(("delete_array", "node+0x18"))
    return actions


def factory_path(node):
    if type(node) is not BitmapNode:
        raise ValueError("factory_path requires an exact BitmapNode")
    """The factory 0x60f4d10 path selection: 'A' (node+0x28 > 7 and
    node+0x34 != 0), 'B' (node+0x28 > 7 and node+0x34 == 0), or 'C'
    (node+0x28 <= 7, the 'bad block contents' report)."""
    if _qword(node.size, "size") > 7:
        return "A" if _dword(node.mag, "magnitude") != 0 else "B"
    return "C"


def materialize_path(node, has_arg4):
    """The materialize 0x60f50c0 path selection: 'fresh' (no arg4),
    'fill' (arg4, node+0x28 > 7, node+0x34 != 0), 'teardown' (arg4,
    node+0x28 > 7, node+0x34 == 0), or 'report' (arg4,
    node+0x28 <= 7)."""
    if type(node) is not BitmapNode or type(has_arg4) is not bool:
        raise ValueError("materialize_path requires an exact BitmapNode and bool has_arg4")
    if not has_arg4:
        return "fresh"
    if _qword(node.size, "size") > 7:
        return "fill" if _dword(node.mag, "magnitude") != 0 \
            else "teardown"
    return "report"


def slot_release(slot):
    """The slot-release 0x6106790 decision: 'chain' (slot+0x10 != 0),
    'flag_delete' (slot+0x10 == 0, slot+0x18 flag byte != 0 and the
    slot+0x00 node non-null), or 'nothing'."""
    if _qword(_field(slot, 0x10, "slot"), "slot +0x10") != 0:
        return "chain"
    # The flag is one byte (cmpb $0x0,0x18(%rdi), 0x6106810), and a null
    # node returns without the dtor or the delete (0x6106819..0x610681c).
    if _byte(_field(slot, 0x18, "slot"), "slot +0x18 flag") != 0 \
            and _qword(_field(slot, 0x00, "slot"), "slot +0x00") != 0:
        return "flag_delete"
    return "nothing"


def reset_helper(old_ptr, new_node):
    """The five reset helpers 0x612a800..0x612aa80: store the fresh node
    into the unique_ptr slot; the old node is destroyed (dtor + sized
    delete 0x48) when non-null. Returns the actions taken."""
    for ptr in (old_ptr, new_node):
        if ptr is not None and type(ptr) not in (int, str):
            raise ValueError("reset_helper requires exact int/str pointers")
        if type(ptr) is str:
            try:
                ptr.encode("utf-8")
            except UnicodeEncodeError:
                raise ValueError("reset_helper requires exact int/str pointers")
    actions = [("store", new_node)]
    # test %r12,%r12 (0x612a846): a zero qword is the null pointer too.
    if type(old_ptr) is int and _qword(old_ptr, "old pointer") == 0:
        old_ptr = None
    if old_ptr is not None:
        actions.append(("dtor", old_ptr))
        actions.append(("delete_sized", old_ptr, NODE_SIZE))
    return actions


def poll_copy(result_byte, arg2_0, arg2_8):
    """The poll-copy 0x61841a0 decision: 'copy' when the result byte or
    either arg2 qword is non-zero, else 'report' (the 'Cannot find the
    meta block' report). The report is built directly in the result
    slot (mov %rbx,%rdi, 0x618422f; call 0x6184256), and both exits
    (0x6184263, 0x618426a) rejoin at 0x61841f1, past the copy at
    0x61841da..0x61841ed: the poll result is never copied there."""
    if _byte(result_byte, "result byte") != 0 \
            or _qword(arg2_0, "arg2 +0x00") != 0 \
            or _qword(arg2_8, "arg2 +0x08") != 0:
        return "copy"
    return "report"


def reset_helper_args(helper, arg1, arg3):
    """The reset helpers' (count, arg4) mapping from their arguments.
    helper: 'a'..'e'; arg1: the first argument; arg3: the third."""
    # Only the five modelled helpers exist: an unknown label (or a
    # str subclass spelling one) silently took the b..e mapping,
    # inventing a (count, arg4) pair no helper produces.
    if type(helper) is not str or helper not in ("a", "b", "c", "d", "e"):
        raise ValueError("unknown reset helper")
    if helper == "a":
        # 0x612a833 loads the count as a dword (mov 0xcc(%rax),%edx).
        return (_dword(_field(arg1, 0xCC, "arg1"), "arg1 +0xCC"),
                _qword(_field(arg1, 0x08, "arg1"), "arg1 +0x08"))
    return (0, _qword(_field(arg1, 0x08, "arg1"), "arg1 +0x08"))
