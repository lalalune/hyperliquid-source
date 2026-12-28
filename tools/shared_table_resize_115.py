"""Python model of node #115 shared-pointer table replace (0x5f0b420).

One whole function from the digest-verified node #115 work binary
(work/hl-node-115.bin, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301):
given an object holding a table of 16-byte shared-pointer entries
(pointer at +0x00, control-block pointer at +0x08), it sizes a fresh
table from std::thread::hardware_concurrency(), allocates and
zero-fills it, and installs it.

Window, in order:

1. Entry zero-store: the object's array field (+0x00) is set to 0
   (0x5f0b431). This happens BEFORE allocation and is the fact the
   rest of the window turns on.
2. Sizing: hardware_concurrency() returns a 32-bit dword in %eax,
   which the window compares as a SIGNED 32-bit integer (cmp $8,%eax;
   jle 0x5f0b5a0 at 0x5f0b447): signed int32(eax) <= 8 (including 0
   and bit-31-set values 0x80000000..0xffffffff) gives k = 3 and
   N = 8; for 9 <= int32(eax) <= 2**30, k is the smallest value >= 4
   with 2**k >= int32(eax) and N = 2**k; for 2**30 < int32(eax) <=
   0x7fffffff, the signed 32-bit shl/jl loop (0x5f0b450..0x5f0b45b)
   wraps to -2**31 at cl=31 and 1 at cl=32 and never terminates. The
   log field (object + 0x08) is set to k before allocation.
3. Allocation: 16*N + 8 bytes (an 8-byte count header holding N,
   then N zeroed 16-byte entries). When N >> 59 is nonzero the
   window instead calls operator new with -1, which throws; that
   guard is unreachable for a 32-bit hardware_concurrency return
   but present in the code and modelled as a raising guard.
4. Install: the fresh table is stored to the array field. The
   window then loads the "old" array from that same field
   (0x5f0b4b5) — which it zeroed in step 1 — so the load always
   yields null, the release loop and the sized free that follow
   are unreachable from this window, and a previous table, if the
   object ever held one, leaks instead of being released.
5. Allocation failure: the only landing pad covers the operator-new
   call; it destroys the object's current array via helper
   0x5f0a1dc and resumes unwinding — but the array field is
   already null at that point, so the helper is skipped and the
   object is left with array null and log k.

The release loop is modelled separately as release_table(),
exactly as written: entries visited last-to-first; a null control
block skipped; a control block whose combined (use, weak) qword
equals 0x100000001 zeroed and then given the dispose virtual
(+0x10) and the destroy virtual (+0x18) directly; otherwise the
use count decremented (plainly when __libc_single_threaded is
nonzero, with LOCK XADD otherwise) and an old use count of 1
calling the dispose helper 0x5d35070 (dispose virtual, then a
weak-count decrement, then the destroy virtual when the old weak
count was 1). A zero use count wraps to 2**32 - 1 with no call.
That loop is unreachable from replace() but executes for real in
the standalone helper 0x5f0a1dc, whose body is excerpted whole in
this packet; release_table() is the shared semantics of both.

The replace() result dict reports the dropped previous table only
so tests can assert the leak; the real window returns void and
exposes no such value.
"""

MASK32 = (1 << 32) - 1
MASK64 = (1 << 64) - 1
SENTINEL = 0x100000001


class AllocationError(Exception):
    """operator new called with -1 (the N >> 59 guard tripped)."""


def size_for_hw(hw):
    """(k, N) for a hardware_concurrency() return value (%eax).

    Mirrors 0x5f0b447..0x5f0b45b literally: %eax is read as a signed
    32-bit integer (`cmp $0x8,%eax; jle 0x5f0b5a0`), so int32(hw) <= 8
    (including 0 and 0x80000000..0xffffffff) gives (3, 8); for
    9 <= int32(hw) <= 2**30, k is the smallest value >= 4 with
    2**k >= int32(hw); for 2**30 < int32(hw) <= 0x7fffffff, the signed
    32-bit `shl %cl,%esi; cmp %eax,%esi; jl` loop wraps at cl=31/32
    and never terminates, which the model refuses with ValueError.
    """
    # hardware_concurrency() returns an unsigned integer: bool,
    # float (NaN would size as 16, inf would loop forever), str and
    # int-subclass spellings never alias that return value.
    if type(hw) is not int or hw < 0:
        raise ValueError("hw must be an exact non-negative integer")
    hw32 = hw & MASK32
    if hw32 >= 0x80000000:
        hw32 -= 1 << 32
    if hw32 <= 8:
        return (3, 8)
    if hw32 > (1 << 30):
        raise ValueError(
            "signed dword hardware_concurrency %d does not terminate" % hw32
        )
    k = 4
    while (1 << k) < hw32:
        k += 1
    return (k, 1 << k)


def allocation_bytes(n):
    """Allocation size for N entries, or raise on the overflow guard."""
    if type(n) is not int or n < 0:
        raise ValueError("n must be an exact non-negative integer")
    if n >> 59:
        raise AllocationError("N %d overflows the size guard" % n)
    return 16 * n + 8


class Control:
    """A libstdc++-shaped control block (vtable + use/weak counts)."""

    def __init__(self, use, weak):
        # Counts are dwords read at native width, but only from
        # exact integers: masking first let bool alias a count
        # (Control(True, True) spelled the 0x100000001 sentinel
        # _count refuses when assigned after construction), an
        # int subclass spell the count through its own __and__,
        # and float/str spellings fault raw with TypeError.
        for name, value in (("use", use), ("weak", weak)):
            if type(value) is not int:
                raise ValueError(
                    "%s count must be an exact integer" % name)
        self.use = use & MASK32
        self.weak = weak & MASK32
        self.dispose_calls = 0
        self.destroy_calls = 0
        self.call_order = []

    def dispose(self):
        self.dispose_calls += 1
        self.call_order.append("dispose")

    def destroy(self):
        self.destroy_calls += 1
        self.call_order.append("destroy")


class Table:
    """A table allocation: header count plus (pointer, control) entries."""

    def __init__(self, header_count, entries):
        self.header_count = header_count
        self.entries = entries


class Obj:
    """The object the window operates on: array field + log field."""

    def __init__(self, array=None, log=None):
        self.array = array
        self.log = log


def _count(control, name):
    """Read a use/weak count at dword width: exact integers only
    (bool refused), wide spellings wrap as the dword does. A
    bool or int subclass assigned after construction would
    otherwise spell the count the release arms compare."""
    # Only an exact str key in the instance dict is the stored
    # count: getattr also spelled a deleted count through a
    # class attribute, and found a str-subclass dict key
    # through hash equality, so the release arms compared a
    # count nobody stored.
    try:
        state = object.__getattribute__(control, "__dict__")
    except AttributeError:
        state = None
    value = None
    found = False
    if type(state) is dict:
        for key in state:
            if type(key) is str and key == name:
                value = state[key]
                found = True
                break
    if not found:
        raise ValueError("%s count is missing" % name)
    if type(value) is not int:
        raise ValueError("%s count must be an exact integer" % name)
    return value & MASK32


def _is_null_qword(value):
    # 0x5f0a212: test %rbx,%rbx; je 0x5f0a204 skips null entry control qwords.
    return value is None or (type(value) is int and (value & MASK64) == 0)


def _control(control):
    if not isinstance(control, Control):
        raise ValueError("control must be a Control")
    return control


def dispose_helper(control):
    """The 0x5d35070 helper: dispose, then read/decrement weak, maybe destroy."""
    _control(control)
    _count(control, "weak")
    control.dispose()
    # 0x5d3508a / 0x5d350b5 load/decrement 0xc(%rbx) AFTER 0x5d3507b _M_dispose().
    old_weak = _count(control, "weak")
    control.weak = (old_weak - 1) & MASK32
    if old_weak == 1:
        control.destroy()


def release_entry(control, single_threaded):
    """One entry of the release loop, exactly as written.

    single_threaded selects the plain decrement (nonzero) versus
    LOCK XADD (zero); the observable result is the same in this
    model, and both arms are tested.
    """
    _control(control)
    use = _count(control, "use")
    weak = _count(control, "weak")
    if ((weak << 32) | use) == SENTINEL:
        control.use = 0
        control.weak = 0
        control.dispose()
        control.destroy()
        return
    control.use = (use - 1) & MASK32
    if use == 1:
        dispose_helper(control)


def release_table(table, single_threaded):
    """The release loop as written: last entry to first, nulls skipped."""
    if type(table) is not Table or type(table.entries) is not list:
        raise ValueError("table must be an exact Table of entries")
    # The header count at alloc+0x38 is the entry count the
    # release loop walks (and free_size sizes the delete
    # from): a header spelling more entries than the modelled
    # list holds released only the listed prefix while the
    # sized delete still covered the header count, and a
    # header spelling fewer released entries past the count
    # the native loop stops at. Refuse the mismatch before
    # any entry is released.
    if type(table.header_count) is not int or \
            (table.header_count & MASK64) != len(table.entries):
        raise ValueError("header count does not match the "
                         "entry list")
    # Validate every entry before releasing any: a malformed
    # entry late in the walk would otherwise leave the entries
    # already visited released and the rest untouched. A list
    # subclass spells the entry range through __iter__.
    for entry in table.entries:
        if type(entry) is not tuple or len(entry) != 2:
            raise ValueError("entry must be a (pointer, control) pair")
        if not _is_null_qword(entry[1]):
            _control(entry[1])
            _count(entry[1], "use")
            _count(entry[1], "weak")
    for _ptr, control in reversed(table.entries):
        if _is_null_qword(control):
            continue
        release_entry(control, single_threaded)


def free_size(header_count):
    """Sized delete[] bytes for a released table (header base)."""
    if type(header_count) is not int:
        # An int subclass overrides __and__ and spells the
        # header count the sized delete is computed from.
        raise ValueError("header_count is not a qword")
    return (16 * (header_count & MASK64) + 8) & MASK64


def replace(obj, hw, single_threaded=False):
    """The window as written: zero, size, allocate, install, return.

    The release loop never runs here: the old array is loaded from
    the field zeroed at entry, so it is always null. The returned
    dict reports the dropped previous table (model-only
    observability for the leak) and whether anything was freed
    (never, from this window).
    """
    # Validate hw before the entry zero-store: a model-only type
    # refusal must not drop the installed table first. (The modelled
    # allocation failure below still leaves {None, k}, as written.)
    k, n = size_for_hw(hw)
    if type(obj) is not Obj:
        # An Obj subclass spells the array/log reads and can
        # drop the zero-store/install stores through property
        # overrides; refuse before the entry zero-store.
        raise ValueError("obj must be an exact Obj")
    dropped_old = obj.array
    obj.array = None  # entry zero-store (0x5f0b431)
    obj.log = k  # log field set before allocation
    allocation_bytes(n)  # raises on the overflow guard; obj left {None, k}
    new_table = Table(n, [(None, None)] * n)  # zeroed entries
    obj.array = new_table  # install (0x5f0b4b8)
    old = None  # load from the zeroed field (0x5f0b4b5): always null
    if old is None:
        return {"dropped_old": dropped_old, "freed": None, "released": False}
    raise AssertionError("unreachable: the zeroed field cannot hold a table")
