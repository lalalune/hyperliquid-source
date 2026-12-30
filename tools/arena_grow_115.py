"""Node #115 arena grow routine (0x605d000) with its region helpers.

Models, literally as written, the arena member routine found in the
node #115 binary that the merged allocate-aligned packet
(RE-001-arena-allocate-aligned-115) cites as its "grow" callee
0x605d000, by contract only:

* ``grow(arena, size)`` -- window 0x605d000..0x605d3a1 (929 bytes):
  asks the region producer for a fresh memory region of ``size``
  bytes; on success it appends the region's 16-byte descriptor
  (address, length) to the back of the block deque embedded in the
  arena object at +0x868, adds ``size`` to the accumulated-bytes
  counter at +0x8e0, runs the notify callee when the tracker pointer
  at +0x8e8 is nonzero, and returns the region address.  A failed
  production (address zero) returns zero with the object untouched.

* The producer chain is modelled literally too: the wrapper
  0x60d5050 forwards (descriptor slot, size, flag byte 1) to the
  region creator 0x60d5000, which stores {0, size} and, for a
  nonzero size, calls mmap(NULL, size, PROT_READ|PROT_WRITE,
  (flag << 0x12) | 0x22, -1, 0) -- with flag 1 the flags word is
  0x40022 (MAP_PRIVATE | MAP_ANONYMOUS | MAP_HUGETLB) -- and folds a
  MAP_FAILED result back to address 0.  The destroy helper
  0x60d4f70 munmaps (address, length) when the address is nonzero;
  the install helper 0x60d4fe0 zeroes the destination descriptor
  and move-assigns the slot into it via 0x60d4fa0 (destroy the
  zeroed destination, copy 16 bytes, zero the source).

* The deque is the libstdc++-shaped std::deque of 16-byte
  descriptors: a map array of node slots (+0x868), a map size
  (+0x870), a start iterator (+0x878 cur, +0x880 first, +0x888
  last, +0x890 node) and a finish iterator (+0x898 cur, +0x8a0
  first, +0x8a8 last, +0x8b0 node); each node is a 0x200-byte chunk
  holding 32 descriptors.  Appending into a finish node that has
  exactly one free descriptor slot left (finish.cur ==
  finish.last - 16) takes the auxiliary path: the deque element
  count is recomputed from the iterator fields and compared
  against the deque max_size 0x7ffffffffffffff (a hit throws
  std::length_error with "cannot create std::deque larger than
  max_size()"), then a fresh chunk is installed in the map slot
  after finish.node -- growing or recentering the map first when
  no slot is free after finish.node (slots at-or-after finish <=
  1).  Map growth allocates a new map of 2 * (old size + 1) slots
  with (old size + 1) * 16 bytes (the old-size-0 case allocates 24
  bytes for 3 slots), with the library overflow discrimination:
  a new size whose bit 60 is set throws std::bad_alloc when bit 61
  is clear and std::bad_array_new_length when it is set.  The map
  is recentered without allocation when its size exceeds twice
  the needed node count (span + 2).  The pushed descriptor becomes
  the last element of the old finish node and finish moves to the
  fresh chunk.

* The notify callee 0x605e830 (window 0x605e830..0x605e859) is
  modelled as part of this packet: it reads the tracker head
  pointer at tracker + 0; when the head's first qword and its
  +0x20 qword are both zero the call is a no-op (counter
  untouched); otherwise it atomically adds the size to the
  counter at tracker + 8 and tail-jumps to the wake callee
  0x606a0c0 with the head pointer.  0x606a0c0 is by contract: it
  is injected as the ``wake`` hook.

* Exception behaviour follows the decoded LSDA of the main
  window: the producer call (0x605d030..0x605d035) has no landing
  pad; every call from 0x605d086 to the end of the body shares
  the landing pad at 0x605d395, which jumps to the shared cleanup
  block 0x605cfd6: destroy the descriptor slot at [r12], verify
  the stack canary, and _Unwind_Resume.  Observable effect: a
  throw out of the append machinery (operator new failures, the
  length_error and the two allocation-length throws) unmaps the
  produced region if it has not been moved into the deque yet
  and leaves the object unchanged; a throw out of the wake hook
  propagates after the append, the counter add and the notify
  counter add have all landed.

External effects are injected as hooks (mmap, munmap, operator
new, operator delete, wake); nothing else is reimplemented.
"""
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



U64 = 0xFFFFFFFFFFFFFFFF
DESCRIPTOR_BYTES = 16
NODE_BYTES = 0x200
DESCRIPTORS_PER_NODE = NODE_BYTES // DESCRIPTOR_BYTES  # 32
DEQUE_MAX_SIZE = 0x7FFFFFFFFFFFFFF
LENGTH_ERROR_MESSAGE = "cannot create std::deque larger than max_size()"

MMAP_PROT = 0x3
MMAP_FLAGS = 0x40022  # (flag byte 1 << 0x12) | 0x22: PRIVATE|ANON|HUGETLB
MAP_FAILED = U64  # -1 as an unsigned qword

# Field offsets within the arena object, as observed in the windows.
OFF_MAP = 0x868
OFF_MAP_SIZE = 0x870
OFF_START_CUR = 0x878
OFF_START_FIRST = 0x880
OFF_START_LAST = 0x888
OFF_START_NODE = 0x890
OFF_FINISH_CUR = 0x898
OFF_FINISH_FIRST = 0x8A0
OFF_FINISH_LAST = 0x8A8
OFF_FINISH_NODE = 0x8B0
OFF_USED = 0x8E0
OFF_NOTIFY = 0x8E8


class LengthError(Exception):
    """std::length_error thrown by the deque size guard."""


class BadAlloc(Exception):
    """std::bad_alloc (operator new failure or the size check)."""


class BadArrayNewLength(Exception):
    """std::bad_array_new_length from the map growth size check."""


def _u64(value):
    return value & U64


def _qword(value, name):
    """Read a modelled qword field or hook result at native
    width: exact integers only. A bool/float/duck spelling must
    not alias a region address, a dormancy qword or a counter
    the binary reads as a qword."""
    if type(value) is not int:
        raise ValueError("%s is not a qword: %r" % (name, value))
    return value & U64


def _slot(obj, name):
    """Read a modelled field slot; a slot deleted after
    construction is a clean refusal, not a raw AttributeError
    after the append already landed.

    Only an exact str key in the instance dict is the stored
    slot: getattr also spelled a deleted slot through a class
    attribute or a subclass property, and found a str-subclass
    dict key through hash equality, so grow appended against
    a field nobody stored."""
    try:
        state = object.__getattribute__(obj, "__dict__")
    except AttributeError:
        raise ValueError("missing slot %r" % name)
    if type(state) is not dict:
        raise ValueError("missing slot %r" % name)
    for key in state:
        if type(key) is str and key == name:
            return state[key]
    raise ValueError("missing slot %r" % name)


def _hook(hooks, name):
    hook = _slot(hooks, name)
    if not callable(hook):
        raise ValueError("hook %r is not callable" % name)
    return hook


def _field(obj, name):
    return _qword(_slot(obj, name), name)


def _i64(value):
    value &= U64
    return value - (1 << 64) if value >= (1 << 63) else value


def _sar(value, shift):
    return _i64(value) >> shift


class Hooks:
    """Injected external effects (see the packet README)."""

    def __init__(self, mmap, munmap, operator_new, operator_delete, wake):
        # mmap(size, prot, flags) -> address, or MAP_FAILED
        self.mmap = mmap
        # munmap(address, length) -> None
        self.munmap = munmap
        # operator_new(nbytes) -> address (raises BadAlloc)
        self.operator_new = operator_new
        # operator_delete(address, nbytes) -> None
        self.operator_delete = operator_delete
        # wake(head) -> None (the by-contract callee 0x606a0c0)
        self.wake = wake


class NotifyTracker:
    """The tracker object pointed at by arena + 0x8e8.

    Memory image: +0 head pointer, +8 counter; the head's own
    first qword (+0) and +0x20 qword decide dormancy.
    """

    def __init__(self, head, counter=0, head_first=0, head_late=0):
        self.head = _qword(head, "head")
        self.counter = _qword(counter, "counter")
        self.head_first = _qword(head_first, "head_first")
        self.head_late = _qword(head_late, "head_late")


class ArenaGrow:
    """Arena object state as the grow window observes it.

    The deque map is a list of node-chunk addresses (list index =
    map slot); node fields of the iterators are slot addresses
    (map_address + 8 * index).  Chunk contents are a dict of
    chunk address -> {byte offset: (address, length)}.
    """

    def __init__(self, hooks, map_address=0, map_slots=(),
                 start_node_index=0, start_cur=0, start_first=0,
                 start_last=0, finish_node_index=0, finish_cur=0,
                 finish_first=0, finish_last=0, start_node_addr=None,
                 finish_node_addr=None, used=0, notify=None,
                 map_size_field=None):
        self.hooks = hooks
        self.map_address = _qword(map_address, "map_address")
        if type(map_slots) not in (list, tuple):
            raise ValueError("map_slots is not a slot list: %r"
                             % (map_slots,))
        self.map_slots = [_qword(v, "map slot") for v in map_slots]
        # The +0x870 field itself; normally len(map_slots), but a
        # caller may state it independently to reproduce the
        # native arithmetic on fabricated field values.
        if map_size_field is not None and type(map_size_field) is not int:
            raise ValueError("map_size is not a qword: %r"
                             % (map_size_field,))
        self.map_size = len(self.map_slots) if map_size_field is None \
            else map_size_field
        for _name, _value in (("start_node_index", start_node_index),
                              ("finish_node_index", finish_node_index),
                              ("start_cur", start_cur),
                              ("start_first", start_first),
                              ("start_last", start_last),
                              ("finish_cur", finish_cur),
                              ("finish_first", finish_first),
                              ("finish_last", finish_last),
                              ("used", used)):
            if type(_value) is not int:
                raise ValueError("%s is not a qword: %r" % (_name, _value))
        if start_node_addr is None:
            start_node_addr = self.map_address + 8 * start_node_index
        if finish_node_addr is None:
            finish_node_addr = self.map_address + 8 * finish_node_index
        self.start_node = start_node_addr
        self.start_cur = start_cur
        self.start_first = start_first
        self.start_last = start_last
        self.finish_node = finish_node_addr
        self.finish_cur = finish_cur
        self.finish_first = finish_first
        self.finish_last = finish_last
        self.used = used
        self.notify = notify
        self.chunks = {}

    # -- descriptor helpers (windows 0x60d5000/0x60d5050/0x60d4f70/
    #    0x60d4fa0/0x60d4fe0) -------------------------------------

    def _create_region(self, size):
        """0x60d5000 via the 0x60d5050 wrapper (flag byte 1)."""
        if size == 0:
            return (0, 0)
        addr = _qword(_hook(_slot(self, "hooks"), "mmap")(
            size, MMAP_PROT, MMAP_FLAGS), "mmap result")
        if addr == MAP_FAILED:
            addr = 0
        return (addr, size)

    def _destroy_region(self, descriptor):
        """0x60d4f70: munmap when the address qword is nonzero."""
        if descriptor[0] != 0:
            _hook(_slot(self, "hooks"), "munmap")(
                descriptor[0], descriptor[1])

    def _canonical_contents(self, raw):
        """Read one chunk's contents as the descriptors it holds.

        A chunk is a 0x200-byte node of 16-byte descriptor slots,
        so every stored entry must spell one: an exact integer
        offset read at native width (bool/float keys refuse),
        masked to a slot multiple of DESCRIPTOR_BYTES inside the
        node, one entry per slot, holding an (address, length)
        pair of exact qwords. Entries spelled any other way are
        no descriptor the node holds: a bool/float key hash-
        aliases a slot, a between-slot or past-node key names a
        descriptor elements() never walks, two keys masking to
        one slot name two descriptors for one slot, and a value
        that is no qword pair is returned as an element verbatim.
        Wide/negative spellings of a slot or a qword are read at
        native width, as every modelled field is.
        """
        if type(raw) is not dict:
            raise ValueError("chunk contents is not a dict: %r"
                             % (raw,))
        contents = {}
        for key, value in raw.items():
            if type(key) is not int:
                raise ValueError(
                    "descriptor offset is not an exact integer: %r"
                    % (key,))
            offset = key & U64
            if offset >= NODE_BYTES or offset % DESCRIPTOR_BYTES:
                raise ValueError(
                    "descriptor offset %r spells no chunk slot"
                    % (key,))
            if offset in contents:
                raise ValueError(
                    "duplicate descriptor offset %d" % offset)
            if type(value) is not tuple or len(value) != 2:
                raise ValueError(
                    "descriptor is not an (address, length) pair: %r"
                    % (value,))
            address, length = value
            contents[offset] = (_qword(address, "descriptor address"),
                                _qword(length, "descriptor length"))
        return contents

    def _install(self, chunk_address, offset, slot):
        """0x60d4fe0 + 0x60d4fa0: zero the destination, move-assign.

        The zeroing makes the destination destroy a no-op, so any
        descriptor previously in the slot is dropped silently.
        Returns the source slot after the move (always (0, 0)).
        """
        chunks = _slot(self, "chunks")
        if type(chunks) is not dict:
            raise ValueError("chunks is not a dict: %r" % (chunks,))
        if not 0 <= offset < NODE_BYTES \
                or offset % DESCRIPTOR_BYTES:
            raise ValueError(
                "install offset %r spells no chunk slot" % (offset,))
        contents = self._canonical_contents(chunks[chunk_address]) \
            if chunk_address in chunks else {}
        contents[offset] = slot
        chunks[chunk_address] = contents
        return (0, 0)

    # -- notify callee (window 0x605e830) --------------------------

    def _notify(self, size):
        tracker = _slot(self, "notify")
        if _field(tracker, "head_first") == 0 \
                and _field(tracker, "head_late") == 0:
            return
        tracker.counter = _u64(_field(tracker, "counter") + size)
        _hook(_slot(self, "hooks"), "wake")(_field(tracker, "head"))

    # -- deque append internals ------------------------------------

    def _node_index(self, node_address):
        return _sar(node_address - _field(self, "map_address"), 3)

    def _map_slot(self, index):
        slots = _slot(self, "map_slots")
        if type(slots) is not list:
            raise ValueError("map_slots is not a list: %r" % (slots,))
        if not 0 <= index < len(slots):
            raise ValueError("map slot %d out of range" % index)
        return _qword(slots[index], "map slot")

    def _iterator_geometry(self):
        """Refuse iterator fields no deque node can spell.

        The start/finish iterators each name one 0x200-byte node:
        last is first + NODE_BYTES and cur sits on a 16-byte
        descriptor slot of that node.  Without this gate a cur
        respelled between slots, before first, or past last made
        grow install the descriptor where elements() never walks
        (or past the chunk end) while still returning the region
        and advancing the used counter, a last respelled to a
        wider node let the auxiliary path install a descriptor
        thousands of bytes into a 512-byte chunk, and node fields
        naming no map slot (unaligned, or finish before start)
        were walked as if they did.  The finish iterator must
        also leave a descriptor slot in its node: cur == last
        spells a 33rd descriptor, which push_back_aux exists to
        prevent.  The start iterator may sit at last (a fully
        consumed start node), as the max_size fabrication does.
        """
        span = (_field(self, "finish_node")
                - _field(self, "start_node")) & U64
        if span % 8 or span >= (1 << 63):
            raise ValueError(
                "iterator node fields spell no map slot span")
        offsets = {}
        for name in ("start", "finish"):
            first = _field(self, name + "_first")
            last = _field(self, name + "_last")
            cur = _field(self, name + "_cur")
            if (last - first) & U64 != NODE_BYTES:
                raise ValueError(
                    "%s iterator spells no node chunk" % name)
            offset = (cur - first) & U64
            if offset % DESCRIPTOR_BYTES or offset > NODE_BYTES:
                raise ValueError(
                    "%s iterator spells no descriptor slot" % name)
            offsets[name] = offset
        if offsets["finish"] == NODE_BYTES:
            raise ValueError(
                "finish iterator spells a descriptor past the "
                "node end")
        if span == 0 and offsets["start"] > offsets["finish"]:
            raise ValueError(
                "start iterator is past the finish iterator")

    def _iterator_chunks(self, aux_throw=False):
        """Refuse iterators whose node slot spells another chunk.

        Geometry alone does not tie an iterator to its node: the
        node field must spell a map slot (map_address + 8 * index
        for a materialized index), that slot must hold a node
        chunk, and first must be the chunk the slot spells.
        Without this gate a first respelled to a foreign chunk
        (cur/last shifted with it, so geometry still spells a
        node) made grow install the descriptor where elements()
        never walks while still returning the region and
        advancing the used counter, a map slot respelled the
        same way stranded every descriptor of the node, node
        fields naming no slot (between slots, before the map,
        or past its materialized slots) were truncated or
        walked into a refusal only after the append landed, and
        two slots spelling one chunk walked its descriptors
        twice.  The materialized map array and every node chunk
        in the span must also fit below the top of the address
        space: no allocation spells storage wrapping past
        2**64, and a wrapping chunk made elements() silently
        drop its live descriptors (or refuse after grow had
        already landed and advanced ``used``), while a wrapping
        map or chunk tail let a producer result alias the
        wrapped tail as fresh storage.  Wide spellings read at
        native width, as every modelled field does.
        ``aux_throw`` keeps the native
        order for fabricated field arithmetic: the auxiliary
        path throws its length_error / allocation-length
        exceptions from the fields alone before any slot is
        dereferenced, so an unmaterialized node index does not
        preempt those throws.
        """
        slots = _slot(self, "map_slots")
        if type(slots) is not list:
            raise ValueError("map_slots is not a list: %r" % (slots,))
        map_address = _field(self, "map_address")
        if map_address + 8 * len(slots) > (1 << 64):
            raise ValueError(
                "map array wraps past the top of the address "
                "space")
        indices = {}
        for name in ("start", "finish"):
            delta = (_field(self, name + "_node") - map_address) & U64
            if delta % 8:
                raise ValueError(
                    "%s node spells no map slot" % name)
            index = delta // 8
            indices[name] = index
            if index < len(slots):
                chunk = self._map_slot(index)
                if chunk == 0:
                    raise ValueError(
                        "%s map slot spells no node chunk" % name)
                if _field(self, name + "_first") != chunk:
                    raise ValueError(
                        "%s iterator spells a chunk its map "
                        "slot does not" % name)
            elif not aux_throw:
                raise ValueError(
                    "%s node spells no map slot" % name)
        seen = set()
        last = min(indices["finish"], len(slots) - 1)
        for index in range(indices["start"], last + 1):
            chunk = self._map_slot(index)
            if chunk == 0:
                raise ValueError(
                    "map slot %d spells no node chunk" % index)
            if chunk in seen:
                raise ValueError(
                    "map slots spell one node chunk twice")
            if chunk + NODE_BYTES > (1 << 64):
                raise ValueError(
                    "map slot %d node chunk wraps past the top "
                    "of the address space" % index)
            seen.add(chunk)

    def _live_descriptors(self, aux_throw=False):
        """Refuse live descriptor slots holding no descriptor.

        A deque node between start and finish is full, the start
        node is full from start.cur to its end, and the finish
        node is full from its start to finish.cur: every live
        descriptor slot holds a constructed descriptor.  Without
        this gate a middle map slot respelled to a chunk with no
        contents entry, a chunk contents entry dropped, or one
        live offset dropped from a chunk's contents made grow
        return the region and advance the used counter while
        elements() silently walked past the missing descriptors
        (a whole middle node's 32 descriptors dropped, while
        the auxiliary path's element count still counted them).
        Presence is checked here, and so is the region each
        live descriptor spells: the producer only ever installs
        a nonzero address with a nonzero length, fitting below
        the top of the address space and aliasing no deque
        storage (the same spelling the mmap freshness gate
        requires of a fresh result), so a live descriptor
        spelling a null, empty, wrapping, or deque-aliasing
        region is one no grow installed -- yet grow appended
        past it and elements() returned it as arena storage a
        later destroy would munmap out from under the deque.
        Region-versus-region overlap is not gated: the hook
        contract lets two grows return one address.  Stale
        descriptors outside the live range are not read.
        ``aux_throw`` keeps the native order for
        fabricated field arithmetic, exactly as in
        ``_iterator_chunks``: the auxiliary path throws its
        length_error / allocation-length exceptions from the
        fields alone before any descriptor is read, so the
        fabricated max_size/overflow states (whose spans name
        no materialized contents at all) keep those throws.
        Callers run ``_iterator_chunks`` first, so every index
        in the span is materialized here.
        """
        if aux_throw:
            return
        chunks = _slot(self, "chunks")
        if type(chunks) is not dict:
            raise ValueError("chunks is not a dict: %r" % (chunks,))
        map_address = _field(self, "map_address")
        start_index = ((_field(self, "start_node") - map_address)
                       & U64) // 8
        finish_index = ((_field(self, "finish_node") - map_address)
                        & U64) // 8
        start_offset = (_field(self, "start_cur")
                        - _field(self, "start_first")) & U64
        finish_offset = (_field(self, "finish_cur")
                         - _field(self, "finish_first")) & U64
        for index in range(start_index, finish_index + 1):
            lo = start_offset if index == start_index else 0
            hi = finish_offset if index == finish_index \
                else NODE_BYTES
            if hi <= lo:
                # A fully consumed start node (or an empty
                # deque) spells no live descriptor slot, so
                # its chunk needs no contents entry.
                continue
            chunk = self._map_slot(index)
            contents = _get_strict(chunks, chunk)
            if type(contents) is not dict:
                raise ValueError(
                    "map slot %d chunk spells no descriptor "
                    "contents" % index)
            # Use the native-width offsets that elements and _install
            # use. Reject duplicate low words before looking up a slot.
            contents = self._canonical_contents(contents)
            for offset in range(lo, hi, DESCRIPTOR_BYTES):
                if offset not in contents:
                    raise ValueError(
                        "live descriptor slot %d of map slot %d "
                        "holds no descriptor" % (offset, index))
                self._live_region(contents[offset], index, offset)

    def _live_region(self, descriptor, index, offset):
        """Refuse a live descriptor spelling no produced region."""
        if type(descriptor) is not tuple or len(descriptor) != 2 \
                or type(descriptor[0]) is not int \
                or type(descriptor[1]) is not int:
            raise ValueError(
                "live descriptor slot %d of map slot %d holds "
                "no region descriptor" % (offset, index))
        address = descriptor[0] & U64
        length = descriptor[1] & U64
        if address == 0 or length == 0 \
                or address + length > (1 << 64):
            raise ValueError(
                "live descriptor slot %d of map slot %d spells "
                "no produced region" % (offset, index))
        slots = _slot(self, "map_slots")
        live = [(_field(self, "map_address"), 8 * len(slots))]
        map_address = _field(self, "map_address")
        start_index = ((_field(self, "start_node") - map_address)
                       & U64) // 8
        finish_index = ((_field(self, "finish_node") - map_address)
                        & U64) // 8
        for slot_index in range(start_index, finish_index + 1):
            live.append((self._map_slot(slot_index), NODE_BYTES))
        for base, span in live:
            if address < base + span and base < address + length:
                raise ValueError(
                    "live descriptor slot %d of map slot %d "
                    "aliases live deque storage" % (offset, index))

    def _aux_throws(self):
        """Whether the auxiliary path throws from the fields
        alone (max_size, then the map-growth size check) before
        any map slot is dereferenced."""
        if self._deque_size() == DEQUE_MAX_SIZE:
            return True
        span_count = _sar(_field(self, "finish_node")
                          - _field(self, "start_node"), 3)
        finish_index = _sar(_field(self, "finish_node")
                            - _field(self, "map_address"), 3)
        map_size = _field(self, "map_size")
        # 0x605d13e: cmp $0x1,%r8; jbe -- the slack is unsigned.
        if _u64(map_size - finish_index) > 1:
            return False
        new_num_nodes = _u64(span_count + 2)
        if _u64(new_num_nodes * 2) < map_size or map_size == 0:
            return False
        return _u64(2 * (map_size + 1)) >> 0x3C != 0

    def _deque_size(self):
        """Element count exactly as the auxiliary path computes it."""
        span = _i64(_field(self, "finish_node")
                    - _field(self, "start_node"))
        count = _sar(span, 3)
        # cmp $1, finish.node / adc $-1: subtract 1, plus the
        # borrow, which is set only when finish.node is zero.
        if _field(self, "finish_node") >= 1:
            count -= 1
        total = _u64(count << 5)
        total = _u64(total + _sar(_field(self, "finish_cur")
                                  - _field(self, "finish_first"), 4))
        total = _u64(total + _sar(_field(self, "start_last")
                                  - _field(self, "start_cur"), 4))
        return total

    def _fresh_allocation(self, address, nbytes, what,
                          source="operator new"):
        """Refuse a producer result spelling no fresh storage.

        The throwing operator new either raises BadAlloc or
        returns storage that aliases nothing live, and the
        anonymous mmap producer likewise returns a fresh
        mapping or MAP_FAILED: never null,
        never the map array, never a node chunk in the
        start..finish span, and never wrapping past the top of
        the address space.  Without this gate a null or
        duplicate chunk result was installed in the slot after
        finish and grow returned the region with ``used``
        advanced, leaving a deque elements() itself refuses
        (a zero finish slot, or one chunk spelled by two
        slots); a chunk aliasing the map array or a live chunk
        overlaid the descriptor storage on live state; and a
        null, old-map, or live-chunk map result rehomed the
        deque onto storage it already owned, with
        operator_delete then freeing the map still in use.
        Refusing here, before the result is installed or the
        old map is deleted, keeps the object unchanged apart
        from any map reallocation that already landed (exactly
        as a BadAlloc from the chunk allocation does).  The
        same gate on the mmap result keeps a region spelling
        the map array or a live chunk (or wrapping past the
        top of the address space) from being appended and
        returned as fresh arena storage the caller then writes
        over the deque itself, and that a later destroy would
        munmap out from under the deque.
        """
        if address == 0 or address + nbytes > (1 << 64):
            raise ValueError(
                "%s result spells no fresh %s" % (source, what))
        slots = _slot(self, "map_slots")
        if type(slots) is not list:
            raise ValueError("map_slots is not a list: %r" % (slots,))
        live = [(_field(self, "map_address"), 8 * len(slots))]
        start_index = self._node_index(_field(self, "start_node"))
        finish_index = self._node_index(_field(self, "finish_node"))
        for index in range(start_index, finish_index + 1):
            live.append((self._map_slot(index), NODE_BYTES))
        for base, length in live:
            if address < base + length and base < address + nbytes:
                raise ValueError(
                    "%s result aliases live deque storage" % source)

    def _append_aux(self, slot):
        """push_back_aux: finish node has one free slot left.

        Returns (slot_after, new_finish_cur).  Raises LengthError,
        BadAlloc or BadArrayNewLength with the object unchanged.
        """
        if self._deque_size() == DEQUE_MAX_SIZE:
            raise LengthError(LENGTH_ERROR_MESSAGE)
        span_count = _sar(_field(self, "finish_node")
                          - _field(self, "start_node"), 3)
        finish_index = _sar(_field(self, "finish_node")
                            - _field(self, "map_address"), 3)
        # 0x605d13b..0x605d142: sub %rax,%r8; cmp $0x1,%r8; jbe
        # 0x605d1a0. The slack is an unsigned qword, so a finish
        # index past the map size wraps high and skips the growth.
        slots_after = _u64(_field(self, "map_size") - finish_index)
        if slots_after <= 1:
            slot = self._grow_map(slot, span_count)
        return self._install_chunk(slot)

    def _grow_map(self, slot, span_count):
        """The map-reallocation half of push_back_aux (0x605d1a0 on)."""
        new_num_nodes = _u64(span_count + 2)
        map_size = _field(self, "map_size")
        if _u64(new_num_nodes * 2) < map_size:
            # Recenter inside the existing map (0x605d2b0).
            shift = _u64(map_size - new_num_nodes) >> 1
            new_start = _field(self, "map_address") + 8 * shift
            self._move_nodes(new_start, span_count)
            self._refresh_iterators(new_start, span_count)
            return slot
        # Allocate a fresh map (0x605d1b5).
        if map_size == 0:
            alloc_bytes = 0x18
            new_map_size = 3
        else:
            new_map_size = _u64(2 * (map_size + 1))
            alloc_bytes = _u64((map_size + 1) << 4)
            if new_map_size >> 0x3C:
                if (new_map_size >> 0x3D) == 0:
                    raise BadAlloc("bad_alloc")
                raise BadArrayNewLength("bad_array_new_length")
        new_map = _qword(_hook(_slot(self, "hooks"), "operator_new")(
            alloc_bytes), "operator new result")
        self._fresh_allocation(new_map, alloc_bytes, "map")
        new_slots = [0] * new_map_size
        start_off = _u64(new_map_size - new_num_nodes) >> 1
        span_incl = _i64(_field(self, "finish_node") + 8
                         - _field(self, "start_node"))
        old_start_index = self._node_index(_field(self, "start_node"))
        if span_incl > 8:
            for k in range(span_incl // 8):
                new_slots[start_off + k] = self._map_slot(
                    old_start_index + k)
        elif span_incl == 8:
            new_slots[start_off] = self._map_slot(old_start_index)
        _hook(_slot(self, "hooks"), "operator_delete")(
            _field(self, "map_address"), _u64(map_size * 8))
        self.map_address = new_map
        self.map_slots = new_slots
        self.map_size = new_map_size
        new_start = new_map + 8 * start_off
        self._refresh_iterators(new_start, span_count)
        return slot

    def _move_nodes(self, new_start, span_count):
        """memmove of the node span within the current map."""
        src = self._node_index(_field(self, "start_node"))
        dst = self._node_index(new_start)
        span_incl = _i64(_field(self, "finish_node") + 8
                         - _field(self, "start_node"))
        slots = _slot(self, "map_slots")
        if type(slots) is not list:
            raise ValueError("map_slots is not a list: %r" % (slots,))
        if span_incl > 8:
            moved = [self._map_slot(src + k)
                     for k in range(span_incl // 8)]
            for k, value in enumerate(moved):
                if not 0 <= dst + k < len(slots):
                    raise ValueError("map slot %d out of range"
                                     % (dst + k))
                slots[dst + k] = value
        elif span_incl == 8:
            if not 0 <= dst < len(slots):
                raise ValueError("map slot %d out of range" % dst)
            slots[dst] = self._map_slot(src)

    def _refresh_iterators(self, new_start, span_count):
        """Node/first/last refresh shared by both map paths."""
        span_bytes = _i64(_field(self, "finish_node")
                          - _field(self, "start_node"))
        self.start_node = new_start
        self.finish_node = new_start + span_bytes
        start_chunk = self._map_slot(self._node_index(self.start_node))
        self.start_first = start_chunk
        self.start_last = start_chunk + NODE_BYTES
        finish_chunk = self._map_slot(self._node_index(self.finish_node))
        self.finish_first = finish_chunk
        self.finish_last = finish_chunk + NODE_BYTES

    def _install_chunk(self, slot):
        """0x605d144: fresh chunk, append, advance finish (0x605d069
        stores the returned value into finish.cur afterwards).

        The slot after finish is checked materialized before the
        chunk allocation: ``_append_aux`` trusts the map_size
        field for its slack arithmetic, so a field claiming slack
        past the last materialized slot (finish sitting in that
        slot) skipped the map growth and only refused here, after
        operator_new had already returned a chunk nothing then
        installed or deleted -- a leaked node chunk on a refusal
        that otherwise left the object unchanged.  After a map
        growth the slot always exists, so this only refuses the
        field-versus-materialized spelling, before any allocation.
        """
        finish_index = self._node_index(_field(self, "finish_node"))
        slots = _slot(self, "map_slots")
        if type(slots) is not list:
            raise ValueError("map_slots is not a list: %r" % (slots,))
        if not 0 <= finish_index + 1 < len(slots):
            raise ValueError("map slot %d out of range"
                             % (finish_index + 1))
        chunk = _qword(_hook(_slot(self, "hooks"), "operator_new")(
            NODE_BYTES), "operator new result")
        self._fresh_allocation(chunk, NODE_BYTES, "node chunk")
        slots[finish_index + 1] = chunk
        chunks = _slot(self, "chunks")
        if type(chunks) is not dict:
            raise ValueError("chunks is not a dict: %r" % (chunks,))
        chunks.setdefault(chunk, {})
        offset = _field(self, "finish_cur") - _field(self, "finish_first")
        slot = self._install(_field(self, "finish_first"), offset, slot)
        self.finish_node = _field(self, "finish_node") + 8
        installed = self._map_slot(self._node_index(self.finish_node))
        self.finish_first = installed
        self.finish_last = installed + NODE_BYTES
        return slot, installed

    # -- the window itself ------------------------------------------

    def grow(self, size):
        """0x605d000: grow the arena by one region of ``size`` bytes.

        Returns the region address, or 0 when production failed.
        Throws LengthError / BadAlloc / BadArrayNewLength for the
        deque-append failures; the produced region is unmapped by
        the cleanup pad in that case and the object is unchanged.
        """
        if type(size) is not int or not 0 <= size <= U64:
            raise ValueError("size must be an exact qword")
        slot = self._create_region(size)
        result = slot[0]
        if result == 0:
            self._destroy_region(slot)  # epilogue destroy: a no-op
            return 0
        try:
            # Validate every slot/qword the append and notify
            # arms read before the first write lands, so a
            # refusal leaves the object unchanged (the cleanup
            # pad below unmaps the produced region). The wake
            # callee's own throw still propagates after the
            # append, exactly as the LSDA pad models it.
            for _name in ("map_address", "map_size", "start_node",
                          "start_cur", "start_first", "start_last",
                          "finish_node", "finish_cur", "finish_first",
                          "finish_last", "used"):
                _field(self, _name)
            self._iterator_geometry()
            if type(_slot(self, "map_slots")) is not list:
                raise ValueError("map_slots is not a list")
            if type(_slot(self, "chunks")) is not dict:
                raise ValueError("chunks is not a dict")
            for _chunk in list(_slot(self, "chunks")):
                self._canonical_contents(
                    _slot(self, "chunks")[_chunk])
            hooks = _slot(self, "hooks")
            _hook(hooks, "munmap")
            aux = _field(self, "finish_cur") \
                == _u64(_field(self, "finish_last") - DESCRIPTOR_BYTES)
            aux_throw = aux and self._aux_throws()
            self._iterator_chunks(aux_throw)
            self._live_descriptors(aux_throw)
            if not aux_throw:
                try:
                    self._fresh_allocation(result, size, "region",
                                           source="mmap")
                except ValueError:
                    # The result spells storage the deque already
                    # owns, so the cleanup pad must not munmap
                    # it: drop the slot before refusing.
                    slot = (0, 0)
                    raise
            if aux:
                _hook(hooks, "operator_new")
            tracker = _slot(self, "notify")
            if tracker is not None:
                for _name in ("head", "counter", "head_first",
                              "head_late"):
                    _field(tracker, _name)
                if _field(tracker, "head_first") != 0 \
                        or _field(tracker, "head_late") != 0:
                    _hook(hooks, "wake")
            # 0x605d04d: sub $0x10,%rax wraps when finish.last is 0
            # (a node ending exactly at 2**64).
            if _field(self, "finish_cur") != _u64(
                    _field(self, "finish_last") - DESCRIPTOR_BYTES):
                offset = _field(self, "finish_cur") \
                    - _field(self, "finish_first")
                slot = self._install(_field(self, "finish_first"),
                                     offset, slot)
                new_finish_cur = _u64(_field(self, "finish_cur")
                                      + DESCRIPTOR_BYTES)
            else:
                slot, new_finish_cur = self._append_aux(slot)
            # The append landed: respell every chunk's contents at
            # native width, as stored descriptors already are.
            chunks = _slot(self, "chunks")
            for _chunk in list(chunks):
                chunks[_chunk] = self._canonical_contents(
                    chunks[_chunk])
            self.used = _u64(_field(self, "used") + size)
            self.finish_cur = new_finish_cur
            if _slot(self, "notify") is not None:
                self._notify(size)
        except BaseException:
            # LSDA landing pad (0x605d395 -> cleanup 0x605cfd6):
            # destroy the slot, then resume unwinding.
            self._destroy_region(slot)
            raise
        self._destroy_region(slot)  # epilogue destroy: moved-from
        return result

    def elements(self):
        """All descriptors currently in the deque, in order."""
        out = []
        first_index = self._node_index(_field(self, "start_node"))
        last_index = self._node_index(_field(self, "finish_node"))
        chunks = _slot(self, "chunks")
        if type(chunks) is not dict:
            raise ValueError("chunks is not a dict: %r" % (chunks,))
        self._iterator_geometry()
        self._iterator_chunks()
        self._live_descriptors()
        index = first_index
        while index <= last_index:
            chunk = self._map_slot(index)
            contents = self._canonical_contents(chunks[chunk]) \
                if chunk in chunks else {}
            lo = _field(self, "start_cur") if index == first_index \
                else chunk
            hi = _field(self, "finish_cur") if index == last_index \
                else chunk + NODE_BYTES
            offset = lo - chunk
            while offset < hi - chunk:
                if offset in contents:
                    out.append(contents[offset])
                offset += DESCRIPTOR_BYTES
            index += 1
        return out
