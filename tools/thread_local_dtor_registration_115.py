"""Python model of node #115's thread-local destructor registration.

RE-001 work item; see
research/work-items/RE-001-thread-local-dtor-registration-115/ for the
evidence packet. The model reproduces the binary behaviour exactly as the
excerpts show it; nothing here is an implementation claim about the
upstream reconstruction.

Layout (TLS slots, relative to %fs:0x0)
----------------------------------------
  -0x1150 guard      0 = idle (also after a drain), -1 = borrowed
  -0x1148 capacity   fallback vector capacity
  -0x1140 vec_ptr    entry array pointer (8 = Vec::new() dangling pointer)
  -0x1138 count      entry count; entries are 16-byte (t, dtor) pairs
  -0x428  guard_struct_ptr  guard object + 0x10
  -0x420  guard_epoch

register_dtor 0x5ca0d20 (t, dtor):
  fast path — GOT 0x64ec9b0 (__cxa_thread_atexit_impl) non-null: tail-jump
  to it with (dtor, t, 0x64fe448) where 0x64fe448 is the GOT slot holding
  __dso_handle (0x64efa20) itself.
  slow path — guard must be 0 (else panic at 0x5ca0de6); guard = -1;
  key::enable 0x5ca0e20; grow when count == capacity (new capacity =
  max(4, 2 * old), helper 0x5c8b980); append (t, dtor); guard = 0.

key::enable 0x5ca0e20: creates the pthread key once (BSS key var
0x64feda8; destructor function from GOT 0x64fedb0 -> runner 0x5ca53f0),
CAS-installs it (the race loser deletes its spare key), then
pthread_setspecific(key, 1) on every call.

dtor_runner 0x5ca53f0 (pthread-key destructor callback): panics if the
guard is non-zero at entry or after any destructor call (0x5ca545c).
Each pass sets guard = -1 (0x5ca5410), pops LIFO (count -= 1), then sets
guard = 0 (0x5ca544d) before calling vec[count].dtor(vec[count].t).  With
count 0 it frees the array only when capacity != 0 (0x5ca5477), resets
(capacity, vec_ptr, count) to (0, 8, 0) and stores guard = 0 (-1 + 1 at
0x5ca549b, or xor at 0x5ca54a0; store at 0x5ca54c9).  It then handles the
guard object at %fs:-0x428 (guard dtor via GOT 0x64dfe58 -> 0x5c98b40
when its refcount hits 0).

Guard object (0x30 bytes, malloc'd by guard_alloc 0x5c9d1f0):
+0x00 refcount = 1, +0x08 = 1, +0x10 epoch from the global counter at
0x6500050, +0x18 = 0, +0x28 = 0. guard_use bumps the refcount and
re-stores guard+0x10 at %fs:-0x428; guard_free clears the first byte of
the string at guard+0x18, invokes the callback at guard+0x20 if
non-null, then lock decq guard+0x08.

Census (callers.tsv): 1153 sites in 604 caller FDEs, 28 distinct
destructors. Two dominant TLS objects: -0x1130 (845 sites, arc-dec
dtors, state byte +0x48) and -0x1180 (287 sites, slice-drop dtors,
state byte +0x20).
"""
def _hex_strict(value):
    """hex() for addresses/offsets/sizes, refusing negative and bool values.

    Built-in hex() happily formats a negative int as '-0x...' and a
    bool as '0x1'. The values formatted in this tool are addresses,
    offsets, slots and sizes computed from parsed input, so a value
    that underflows below zero (or a bool leaking in from a parsed
    flag) silently produces plausible-looking wrong evidence instead
    of failing. Reject bool and negative values; every non-negative
    int (including __index__ types) formats exactly as hex().
    """
    import operator

    if isinstance(value, bool):
        raise TypeError("hex value must be an int, not bool")
    try:
        ivalue = operator.index(value)
    except TypeError:
        raise TypeError(
            "hex value must be an int, not %r" % type(value).__name__) from None
    if ivalue < 0:
        raise ValueError("hex value must be non-negative, got %d" % ivalue)
    return hex(ivalue)



# TLS slot offsets relative to %fs:0x0.
GUARD_SLOT = -0x1150
CAPACITY_SLOT = -0x1148
VEC_PTR_SLOT = -0x1140
COUNT_SLOT = -0x1138
GUARD_STRUCT_PTR_SLOT = -0x428
GUARD_EPOCH_SLOT = -0x420

DSO_HANDLE_SLOT = 0x64FE448
DSO_HANDLE = 0x64EFA20
GOT_CXA_THREAD_ATEXIT = 0x64E0510
GOT_CXA_THREAD_ATEXIT_IMPL = 0x64EC9B0
GOT_GROW_ONE = 0x64EC878
GOT_KEY_DTOR_FN = 0x64FEDB0
KEY_VAR = 0x64FEDA8
DANGLING_PTR = 8  # Vec::new() dangling pointer for 8-aligned entries

def _exact(value, name, mask=(1 << 64) - 1):
    # A native field read exactly: bool/float spellings never
    # alias, wide values wrap to the field width.
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value & mask


def _count(value, name):
    if type(value) is not int or value < 0:
        raise ValueError("%s must be an exact count" % name)
    return value


def _signed(value, name, bits=64):
    value = _exact(value, name, (1 << bits) - 1)
    return value - (1 << bits) if value >= (1 << (bits - 1)) else value


def _field(obj, name, label):
    """Read a modelled field by its exact str key.

    A field deleted after construction crashed register/run/
    enable with a raw AttributeError, and a str-subclass key
    hash-equal to guard/capacity/entries/key spelled a slot
    nobody stored under that name. Only fields on the arm
    actually read go through here (the fast path reads none).
    """
    try:
        state = object.__getattribute__(obj, "__dict__")
    except AttributeError:
        state = None
    if type(state) is dict:
        for key in state:
            if type(key) is str and key == name:
                return state[key]
    raise ValueError("%s is missing field %r" % (label, name))


GLOBAL_EPOCH_COUNTER = 0x6500050

REGISTER_DTOR = 0x5CA0D20
KEY_ENABLE = 0x5CA0E20
DTOR_RUNNER = 0x5CA53F0
GUARD_ALLOC = 0x5C9D1F0
GUARD_USE = 0x5CA44A0
GUARD_FREE = 0x5C98B40
GROW_ONE = 0x5C8B620
GROW_HELPER = 0x5C8B980

# Census, pinned by research/work-items/RE-001-thread-local-dtor-registration-115/.
CENSUS_SITES = 1153
CENSUS_CALLER_FDES = 604
CENSUS_DTORS = 28
# dtor address -> (shape, state-byte offset, sites)
DTOR_TABLE = {
    0x15B6CA0: ("slice-drop", 0x20, 3),
    0x15B6CC0: ("arc-dec", 0x48, 32),
    0x1619FE0: ("arc-dec-call", 0x08, 1),
    0x16293A0: ("multi-slice-drop", 0xA0, 1),
    0x16F0F10: ("arc-dec", 0x48, 16),
    0x26A0570: ("inner-counter-callback", 0x08, 1),
    0x26A05D0: ("slice-drop", 0x20, 173),
    0x26A05F0: ("arc-dec", 0x48, 76),
    0x2E941A0: ("arc-dec", 0x48, 1),
    0x3F11060: ("inner-counter-callback", 0x08, 1),
    0x3F110C0: ("arc-dec", 0x48, 1),
    0x4752F70: ("oncecell-state", 0x18, 1),
    0x4752FE0: ("delegate-call", 0x38, 1),
    0x4780330: ("slice-drop", 0x20, 2),
    0x4E390E0: ("inner-counter-callback", 0x08, 1),
    0x4E39140: ("arc-dec", 0x48, 68),
    0x4E39190: ("slice-drop", 0x20, 109),
    0x5BB5200: ("global-refcount-dec", 0x28, 1),
    0x5BB9630: ("non-atomic-dec-tail", 0x08, 1),
    0x5BC1830: ("inner-counter-callback", 0x08, 1),
    0x5C7F7D0: ("arc-dec-tail", 0x08, 2),
    0x5C7F7F0: ("call-then-arc-dec", 0x08, 2),
    0x5CCC7E0: ("inner-counter-callback", 0x08, 1),
    0x5CD8510: ("arc-dec-tail", 0x08, 1),
    0x5CDF3E0: ("arc-dec-call", 0x08, 1),
    0x5CDF410: ("arc-dec", 0x48, 651),
    0x5CFFCA0: ("arc-dec-at-0x10", 0x28, 2),
    0x5D00840: ("arc-dec-at-0x10", 0x28, 2),
}
# TLS offset -> (sites, destructor family)
TLS_OBJECTS = {
    -0x1130: (845, "arc-dec"),
    -0x1180: (287, "slice-drop"),
    -0x10E0: (4, "arc-dec-at-0x10"),
    -0x470: (2, "call-then-arc-dec"),
    -0x480: (2, "arc-dec-tail"),
    "caller-passed": (13, "mixed"),
}


class RegistrationPanic(Exception):
    """Raised when register_dtor is called while the guard is non-zero
    (re-entrant registration)."""


class RunnerPanic(Exception):
    """Raised when the guard is non-zero at dtor runner entry or after a
    destructor call."""


def grow_capacity(old_cap):
    """New capacity from the grow helper 0x5c8b980: max(4, 2 * old)."""
    return max(4, (2 * _exact(old_cap, "capacity")) & ((1 << 64) - 1))


class KeyState:
    """Models key::enable 0x5ca0e20: the pthread key at BSS 0x64feda8."""

    def __init__(self):
        self.key = 0  # BSS key var, initial 0
        self.setspecific_calls = 0
        self.spare_keys_deleted = 0

    def enable(self):
        """Create the key once (CAS-install); setspecific(key, 1) every time.
        Returns True when this call created the key."""
        key = _exact(_field(self, "key", "key state"),
                     "pthread key", 0xFFFFFFFF)
        calls = _count(_field(self, "setspecific_calls", "key state"),
                       "setspecific calls")
        created = False
        if key == 0:
            self.key = 1  # pthread_key_create; any non-zero key value
            created = True
        self.setspecific_calls = calls + 1
        return created

    def race_loser(self):
        """The losing side of the creation race deletes its spare key."""
        self.spare_keys_deleted = _count(
            _field(self, "spare_keys_deleted", "key state"),
            "spare keys deleted") + 1


class DtorRegistry:
    """The per-thread fallback registry: the TLS slots at -0x1150..-0x1138
    plus the pthread key that carries the runner."""

    def __init__(self):
        self.guard = 0
        self.capacity = 0
        self.vec_ptr = DANGLING_PTR
        self.entries = []  # list of (t, dtor)
        self.key = KeyState()
        self.freed = False

    @property
    def count(self):
        return len(self.entries)

    def register_dtor(self, t, dtor, impl_present=False):
        """register_dtor 0x5ca0d20. With the libc impl present, dispatches
        to it and returns the (dtor, t, dso_handle) it would be called
        with; otherwise runs the pthread-key fallback."""
        if type(impl_present) is not bool:
            impl_present = _exact(impl_present, "impl flag", 0xFF) != 0
        if impl_present:
            return ("fast-path", dtor, t, DSO_HANDLE_SLOT)
        # The guard panic is the native first failure: it fires
        # before capacity/count/key exactness is read. Then every
        # field the slow path touches -- capacity, the entry
        # count (entries must be the exact list the count slot
        # mirrors, never past capacity), and the pthread key --
        # validates before guard is poisoned to -1.
        guard = _signed(_field(self, "guard", "registry"), "guard")
        if guard != 0:
            raise RegistrationPanic(f"guard is {guard}, registration refused")
        capacity = _exact(_field(self, "capacity", "registry"),
                          "capacity")
        entries = _field(self, "entries", "registry")
        if type(entries) is not list:
            raise ValueError("entries must be the exact entry list")
        count = _count(len(entries), "count")
        if count > capacity:
            raise ValueError("count past capacity")
        key_state = _field(self, "key", "registry")
        _exact(_field(key_state, "key", "key state"),
               "pthread key", 0xFFFFFFFF)
        _count(_field(key_state, "setspecific_calls", "key state"),
               "setspecific calls")
        _count(_field(key_state, "spare_keys_deleted", "key state"),
               "spare keys deleted")
        self.guard = -1
        key_state.enable()
        if count == capacity:
            self.capacity = grow_capacity(capacity)
            self.freed = False
        entries.append((t, dtor))
        self.guard = 0
        return ("slow-path", dtor, t, DSO_HANDLE_SLOT)

    def run_dtors(self):
        """dtor_runner 0x5ca53f0: drain LIFO, free the array if one was
        allocated, reset the slots and leave the guard at 0. Returns the
        list of (dtor, t) calls in the order made."""
        guard = _signed(_field(self, "guard", "registry"), "guard")
        if guard != 0:
            raise RunnerPanic(f"guard is {guard} at runner entry")
        # Every entry validates before the first pop, so a
        # malformed entry cannot half-drain the registry.
        entries = _field(self, "entries", "registry")
        if type(entries) is not list:
            raise ValueError("entries must be the exact entry list")
        for entry in entries:
            if type(entry) is not tuple or len(entry) != 2 \
                    or not callable(entry[1]):
                raise ValueError("entry must be a (t, dtor) pair")
        _exact(_field(self, "capacity", "registry"), "capacity")
        calls = []
        while entries:
            t, dtor = entries.pop()
            calls.append((dtor, t))
            dtor(t)
            # 0x5ca545c re-checks the guard before the next pass.
            guard = _signed(_field(self, "guard", "registry"), "guard")
            if guard != 0:
                raise RunnerPanic(f"guard is {guard} after a dtor call")
        # 0x5ca5477: free only a non-zero capacity. A dtor may have
        # registered (and grown the array), so read it after the drain.
        if _exact(_field(self, "capacity", "registry"), "capacity") != 0:
            self.freed = True
        self.capacity = 0
        self.vec_ptr = DANGLING_PTR
        # The guard is -1 here (0x5ca5410); 0x5ca54c9 stores -1 + 1.
        self.guard = 0
        return calls


class GuardObject:
    """The 0x30-byte guard object (guard_alloc / guard_use / guard_free)."""

    SIZE = 0x30

    def __init__(self, epoch):
        self.refcount = 1  # +0x00
        self.second = 1  # +0x08
        self.epoch = _exact(epoch, "epoch")  # +0x10, global counter
        self.string_first_byte = 0  # +0x18
        self.callback = None  # +0x20
        self.extra = 0  # +0x28
        self.callback_calls = []

    @classmethod
    def alloc(cls, epoch_counter):
        """guard_alloc 0x5c9d1f0: malloc(0x30), epoch from the global
        counter (0x5c9d230/0x5c9d234 panics at UINT64_MAX instead of
        wrapping to 0), key::enable, guard+0x10 stored at %fs:-0x428."""
        cur = _exact(epoch_counter[0], "epoch counter")
        if cur == (1 << 64) - 1:
            raise RegistrationPanic("guard epoch counter overflow at UINT64_MAX")
        epoch_counter[0] = (cur + 1) & ((1 << 64) - 1)
        return cls(epoch_counter[0])

    def use(self):
        """guard_use 0x5ca44a0: lock incq (*guard)."""
        self.refcount = (_exact(self.refcount, "refcount") + 1) \
            & ((1 << 64) - 1)

    def free(self):
        """guard_free 0x5c98b40: clear the string's first byte, invoke the
        callback at +0x20 if non-null, lock decq guard+0x08."""
        second = _exact(self.second, "second count")
        _byte = _exact(self.string_first_byte, "string first byte", 0xFF)
        # The callback validates before any mutation: a
        # non-callable callback (or a deleted callback /
        # non-list callback_calls) used to clear the string
        # byte and record the call, then crash with a raw
        # TypeError/AttributeError with second never
        # decremented. callback_calls is only read on the arm
        # that records a call.
        try:
            callback = self.callback
        except AttributeError:
            raise ValueError("guard callback is missing")
        if callback is not None:
            if not callable(callback):
                raise ValueError(
                    "guard callback must be callable or None")
            try:
                calls = self.callback_calls
            except AttributeError:
                raise ValueError("callback calls are missing")
            if type(calls) is not list:
                raise ValueError(
                    "callback calls must be the exact call list")
        self.string_first_byte = 0
        if callback is not None:
            self.callback_calls.append(callback)
            callback()
        self.second = (second - 1) & ((1 << 64) - 1)


class TlsObject:
    """A thread-local object as a destructor sees it: a byte-addressable
    struct with a state byte, a discriminant qword and a refcounted inner
    object. Field offsets are the ones the destructor bodies use."""

    def __init__(self, state_offset, discriminant=0, refcount=1):
        self.state_offset = _signed(state_offset, "state offset")
        self.state = 0  # the state byte, 0 = live, 1 = registered, 2 = dropped
        self.discriminant = _exact(discriminant, "discriminant")
        self.refcount = _exact(refcount, "refcount")
        self.dropped_via = None
        self.dropped = False

    def mark_dropped(self):
        self.state = 2

    def arc_dec_drop(self, drop_a, drop_b):
        """The +0x48 arc-dec shape (0x5cdf410 family): mark +0x48 = 2,
        then by the discriminant at +0x08 (2 = already dropped, return;
        0 -> drop_a, 1 -> drop_b) decrement the refcount at +0x10 and
        call the drop helper when it hits 0."""
        discriminant = _exact(self.discriminant, "discriminant")
        if discriminant not in (0, 1, 2):
            raise ValueError("discriminant must be 0, 1 or 2")
        refcount = _exact(self.refcount, "refcount")
        self.mark_dropped()
        if discriminant == 2:
            return None
        self.refcount = (refcount - 1) & ((1 << 64) - 1)
        if self.refcount == 0:
            self.dropped = True
            self.dropped_via = drop_a if discriminant == 0 else drop_b
            return self.dropped_via
        return None

    def slice_drop(self, count, elem_size=0x38):
        """The +0x20 slice-drop shape: mark +0x20 = 2, drop count
        elements of elem_size bytes starting at +0x10."""
        count = _exact(count, "slice count")
        elem_size = _exact(elem_size, "element size")
        self.mark_dropped()
        self.dropped = True
        self.dropped_via = ("slice", count, elem_size)
        return self.dropped_via

    def inner_counter_callback(self, inner_counter, callback):
        """The +0x08 inner-counter shape (0x26a0570): always store 2 at
        +0x08 (0x26a0575); if old state != 1 return cleanly (0x26a057b);
        if the inner counter at +0x820 is already 0 panic on underflow
        (0x26a0587/0x26a058a); otherwise decrement it and invoke the
        callback when it hits 0."""
        state = _exact(self.state, "state byte", 0xFF)
        self.mark_dropped()
        if state != 1:
            return False
        counter = _exact(inner_counter[0], "inner counter")
        if counter == 0:
            raise RegistrationPanic("inner-counter underflow at 0")
        inner_counter[0] = (counter - 1) & ((1 << 64) - 1)
        if inner_counter[0] == 0 and callback is not None:
            callback()
            return True
        return False


def census_summary():
    """The 1153-site census as pinned in callers.tsv / records.json."""
    return {
        "sites": CENSUS_SITES,
        "distinct_caller_fdes": CENSUS_CALLER_FDES,
        "distinct_dtors": CENSUS_DTORS,
        "tls_objects": TLS_OBJECTS,
        "dtor_site_counts": {_hex_strict(a): v[2] for a, v in DTOR_TABLE.items()},
    }
