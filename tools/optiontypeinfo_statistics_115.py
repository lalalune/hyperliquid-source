"""Python model of node #115 OptionTypeInfo::AsCustomSharedPtr<Statistics>.

Pinned by RE-001 work item RE-001-optiontypeinfo-statistics-115
against work/hl-node-115.bin (SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).

The behaviour: the builder 0x6071520 fills a 0xb8-byte OptionTypeInfo
record for a custom shared_ptr Statistics option (type 22) and
installs the two create hooks at +0x18/+0x20 (the std::function
manager 0x606fa80 and the invoker 0x60780a0, both resolved through
GOT RELATIVE slots). The manager answers the std::function manager
ops; the invoker either takes the "id" fast path (release the
destination shared_ptr and return an empty Status) or forwards to
the create-by-name host 0x6077820, which is pinned by open PR #3386
and is modelled here only through its published contract.

Unknowns kept separate from pinned facts (see the packet README):
the semantic names of the invoker's id-string / name-string args
beyond their observed roles, and the OptionVerificationType /
OptionTypeFlags enum spellings for the raw values 3 / 1 used by the
single installing call site.
"""

TYPE_CUSTOM_SHARED_PTR = 22
RECORD_SIZE = 0xB8

MANAGER = 0x606FA80
INVOKER = 0x60780A0
CREATE_HOST = 0x6077820

# Address of the lambda typeinfo object; its vtable is
# __cxxabiv1::__class_type_info + 0x10 and its name string lives at
# 0x975620 (see the packet relocations.txt).
TYPEINFO_OBJECT = 0x64D2D38
TYPEINFO_NAME = 0x975620

# Packed use/weak-count value meaning use == 1 and weak == 1.
PACKED_LAST = 0x100000001
MASK64 = 0xFFFFFFFFFFFFFFFF


def _is_null_qword(value):
    return value is None or (type(value) is int and (value & MASK64) == 0)


def _exact(value, name, mask=0xFFFFFFFF):
    # A native field read exactly: bool/float spellings never alias,
    # wide values wrap to the field width.
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value & mask


def _bytes_like(value, name):
    # The id/name strings are byte slices: only exact bytes spell
    # one. A bytearray/memoryview spelling compared equal to
    # b"id"/b"" and took the destructive release fast path (or
    # installed the default in the host contract) for a mutable
    # buffer the binary never had.
    if type(value) is not bytes:
        raise ValueError("%s must be exact bytes" % name)
    return value


def build_record(offset, verification, flags):
    """The 0xb8-byte record 0x6071520 writes to out.

    Field map (offsets are bytes from the record start):
      +0x00  offset        (esi)
      +0x08  zero (16 bytes)
      +0x18  manager       0x606fa80 (GOT 0x64eda58)
      +0x20  invoker       0x60780a0 (GOT 0x64eda60)
      +0x28  zero (up to +0xa8)
      +0xa8  type          22 (custom shared_ptr kind)
      +0xac  verification  (edx)
      +0xb0  flags         (ecx | 0x400, OptionTypeFlags::kShared)
    The builder first fills an identical stack temporary at rsp+0x10
    and then writes the record field-wise; the only manager call it
    emits (out+0x8, temp+0x8, op 2) is a proven no-op, see
    builder_manager_call().
    """
    record = {"+0x00": _exact(offset, "offset")}
    for off in range(0x08, 0x18, 8):
        record["+%#04x" % off] = 0
    record["+0x18"] = MANAGER
    record["+0x20"] = INVOKER
    for off in range(0x28, 0xA8, 8):
        record["+%#04x" % off] = 0
    record["+0xa8"] = TYPE_CUSTOM_SHARED_PTR
    record["+0xac"] = _exact(verification, "verification")
    # 0x6071526 or $0x4,%ch precedes both dword stores
    # (0x6071604 temporary, 0x6071686 record).
    record["+0xb0"] = _exact(flags, "flags") | 0x400
    return record


def builder_manager_call():
    """The manager call inside the builder (site 0x607161e).

    The builder calls the manager with op 2 (clone_functor) on a
    zeroed functor storage. The manager's op-2 branch returns 0
    without touching memory (the lambda captures nothing), so the
    call has no observable effect on the record. Returns the
    manager's return code (0) and the (empty) list of writes.
    """
    return 0, []


def manager(op, functor_ptr=None):
    """The std::function manager 0x606fa80.

    op 0 (get_type_info):  *(out) = 0x64d2d38, the lambda typeinfo.
    op 1 (get_functor_ptr): *(out) = functor_ptr.
    op 2 (clone_functor) / op 3 (destroy_functor) / anything else:
    no-op, returns 0 (the lambda is empty: nothing to copy or free).
    Returns (written_value_or_None, return_code).
    """
    # The manager op is a dword: bool/float spellings of 0/1 must
    # not select a storing arm.
    op = _exact(op, "manager op")
    if op == 0:
        return TYPEINFO_OBJECT, 0
    if op == 1:
        # The stored functor pointer is a qword; unread on other ops.
        return _exact(functor_ptr, "functor pointer",
                      0xFFFFFFFFFFFFFFFF), 0
    return None, 0


class Status:
    """A 16-byte RocksDB Status: code dword at +0x00, subcode word
    at +0x04, state pointer qword at +0x08."""

    def __init__(self, code=0, subcode=0, state=None):
        self.code = _exact(code, "status code")
        self.subcode = _exact(subcode, "status subcode", 0xFFFF)
        self.state = state

    @classmethod
    def empty(cls):
        return cls(0, 0, None)

    def is_empty(self):
        return (_exact(self.code, "status code") == 0
                and _exact(self.subcode, "status subcode", 0xFFFF) == 0
                and _is_null_qword(self.state))

    def __repr__(self):
        return "Status(code=%d, subcode=%d, state=%r)" % (
            _exact(self.code, "status code"),
            _exact(self.subcode, "status subcode", 0xFFFF), self.state)


class CountedBase:
    """A shared_ptr control block: vtable slots 0x10 (dispose) and
    0x18 (destroy), packed use/weak counts at +0x08."""

    def __init__(self, use=1, weak=1, dispose=None, destroy=None):
        # Construction is a field write: counts exact-read here.
        self.use = _exact(use, "use count")
        self.weak = _exact(weak, "weak count")
        self.dispose = dispose or (lambda cb: None)
        self.destroy = destroy or (lambda cb: None)
        self.disposed = False
        self.destroyed = False

    def packed(self):
        return ((_exact(self.weak, "weak count") << 32)
                | _exact(self.use, "use count"))

    def release(self, selector_zero, dispose_fn=None):
        """The counted release 0x60780a0 inlines (same rule as the
        0x5d35070 helper it calls when the old use-count is 1).

        packed == 0x100000001: zero the counts, call dispose (vtable
        slot 0x10) then destroy (vtable slot 0x18). Otherwise decrement
        the use count (lock xadd when the 0x64ed290 selector byte is
        0, plain decrement otherwise); when the old use-count was 1,
        call dispose_fn (or the default 0x5d35070 cold path: dispose,
        then reload/decrement weak_count and call destroy if old weak
        was 1). Returns True when the object was disposed, else False.
        """
        # The selector is the byte at 0x64ed290: exact-read it
        # before deciding (1.0/"x" never select an arm).
        selector_zero = _exact(selector_zero, "selector byte", 0xFF)
        if _exact(self.use, "use count") == 0:
            # Already released (e.g. dispose raised on the first
            # attempt): a retry must not wrap use to 2**32-1 or
            # dispose/destroy a second time.
            return bool(self.disposed)
        if self.packed() == PACKED_LAST:
            self.use = 0
            self.weak = 0
            # A raising dispose still owes destroy, and the flags
            # must record both so a retry is a no-op above.
            try:
                self.dispose(self)
            finally:
                self.disposed = True
                try:
                    self.destroy(self)
                finally:
                    self.destroyed = True
            return True
        old_use = _exact(self.use, "use count")
        # selector_zero only chooses the atomic vs plain decrement;
        # the resulting count is the same either way.
        self.use = (old_use - 1) & 0xFFFFFFFF
        if old_use == 1:
            if dispose_fn is not None:
                try:
                    dispose_fn(self)
                finally:
                    self.disposed = True
            else:
                # 0x607816b -> 0x5d35070 (_M_release_last_use_cold): call
                # _M_dispose (*0x10), then reload and decrement 32-bit
                # weak_count (+0x0c) and call _M_destroy (*0x18) iff old_weak == 1.
                try:
                    self.dispose(self)
                finally:
                    self.disposed = True
                    old_weak = _exact(self.weak, "weak count")
                    self.weak = (old_weak - 1) & 0xFFFFFFFF
                    if old_weak == 1:
                        try:
                            self.destroy(self)
                        finally:
                            self.destroyed = True
            return True
        return False


class SharedPtr:
    """A 16-byte shared_ptr slot: object pointer + control block."""

    def __init__(self, obj=None, control=None):
        self.obj = obj
        self.control = control

    def is_null(self):
        return _is_null_qword(self.obj) and _is_null_qword(self.control)


def _exact_status(out):
    if type(out) is not Status \
            or set(out.__dict__) != {"code", "subcode", "state"} \
            or any(type(k) is not str for k in out.__dict__):
        raise ValueError("out must be an exact Status")
    _exact(out.code, "status code")
    _exact(out.subcode, "status subcode", 0xFFFF)
    return out


def _exact_slot(slot, allow_none=False):
    if _is_null_qword(slot) and allow_none:
        return None
    if type(slot) is not SharedPtr \
            or set(slot.__dict__) != {"obj", "control"} \
            or any(type(k) is not str for k in slot.__dict__):
        raise ValueError("slot must be an exact SharedPtr")
    control = slot.control
    if not _is_null_qword(control):
        if type(control) is not CountedBase \
                or set(control.__dict__) != {
                    "use", "weak", "dispose", "destroy",
                    "disposed", "destroyed"} \
                or any(type(k) is not str for k in control.__dict__) \
                or not callable(control.dispose) \
                or not callable(control.destroy) \
                or type(control.disposed) is not bool \
                or type(control.destroyed) is not bool:
            raise ValueError("control must be an exact CountedBase")
        _exact(control.use, "use count")
        _exact(control.weak, "weak count")
    return slot


def invoker(out, config_options, id_string, name_string, dest, create_host,
            selector_zero=1, dispose_fn=None):
    """The std::function _M_invoke 0x60780a0.

    out: Status to fill (returned). config_options: passed through
    to the create host as its 2nd arg. id_string (rcx): a string
    whose length must be 2 and whose first two bytes are "id" for the
    fast path. name_string (r8): the factory name handed to the
    create host. dest (r9): pointer to the destination shared_ptr
    slot. create_host: callable modelling 0x6077820 (pinned by open
    PR #3386; see create_host_contract()).

    Fast path (id_string == b"id" and name_string == b""): release
    the shared_ptr at *dest (zero the slot, release its control
    block), write an empty Status to out, return out. Otherwise
    forward to the create host as (out, config_options, name_string,
    *dest) and return out.
    """
    # Validate every operand the chosen arm will read before the
    # fast path releases anything or the host is called: a dict
    # or tuple dest, a duck-typed out/slot/control, or a
    # non-callable dispose/host must refuse with the slot and
    # counts untouched, not part-way through the release.
    out = _exact_status(out)
    id_string = _bytes_like(id_string, "id string")
    name_string = _bytes_like(name_string, "name string")
    if type(dest) is not list or len(dest) != 1:
        raise ValueError("dest must be an exact one-slot list")
    slot = _exact_slot(dest[0], allow_none=True)
    if (len(id_string) == 2 and id_string[:2] == b"id"
            and len(name_string) == 0):
        if _is_null_qword(slot):
            # 0x6078109 reads the control block at 0x8(%rax) with no
            # null test on the slot pointer loaded at 0x60780be: a
            # null slot faults here, it never yields an OK Status.
            raise ValueError("id fast path dereferences a null slot")
        if not _is_null_qword(slot.control):
            _exact(selector_zero, "selector byte", 0xFF)
            if dispose_fn is not None and not callable(dispose_fn):
                raise ValueError("dispose_fn must be callable or None")
        # 0x6078111 zeroes both slot qwords before 0x6078114
        # tests the control block, so an object pointer with a
        # null control block is cleared too.
        control = slot.control
        slot.obj = None
        slot.control = None
        # Empty out before release: a raising dispose otherwise
        # left the caller's stale Status in out beside the
        # already-cleared slot, readable as the fast-path result.
        out.code, out.subcode, out.state = 0, 0, None
        if not _is_null_qword(control):
            control.release(selector_zero, dispose_fn)
        out.code, out.subcode, out.state = 0, 0, None
        return out
    if not callable(create_host):
        raise ValueError("create_host must be callable")
    create_host(out, config_options, name_string, dest[0])
    return out


def create_host_contract(out, config_options, name_string, slot):
    """Contract-only model of the create-by-name host 0x6077820.

    The host's internals are pinned by open PR #3386, not here.
    Its published dispatch (from that PR's README): an empty name or
    "BasicStatistics" constructs a fresh StatisticsImpl via ctor
    0x6071a00; a name matching the registrar-built global is released
    with an empty Status; any other name goes through the registry
    lookup 0x609e510 with translator 0x6076b20 and Status builder
    0x61cf670 (open PR #3440). This stub reproduces only the branch
    whose outcome is fixed by that contract and marks the rest as a
    parse-path outcome the caller must resolve. slot is the
    destination shared_ptr slot, installed in place; the control block
    it held before is released after the new pair is stored
    (0x6077b8e..0x6077bea, RE-001-stats-level-byte-115).
    """
    out = _exact_status(out)
    slot = _exact_slot(slot)
    name_string = _bytes_like(name_string, "name string")
    if name_string in (b"", b"BasicStatistics"):
        # 0x60778d5..0x60778ea empties the Status before the name is
        # even tested, so it precedes the install and the release.
        out.code, out.subcode, out.state = 0, 0, None
        # 0x6077b8e stores the object, 0x6077b92 loads the previous
        # control block, 0x6077ba1 stores the new one; 0x6077bac then
        # null-tests the previous block and releases it by the same
        # counted rule as the invoker (packed test 0x6077bc5, last-use
        # helper 0x5d35070 at 0x6077de0). The selector byte only picks
        # the atomic or plain decrement; the counts are the same.
        previous = slot.control
        slot.obj = "StatisticsImpl"
        slot.control = CountedBase()
        if not _is_null_qword(previous):
            previous.release(1)
        return "default"
    return "parse_path"
