"""Python model of node #115 OptionTypeInfo::AsCustomSharedPtr<SystemClock>.

Pinned by RE-001 work item RE-001-optiontypeinfo-systemclock-115
against work/hl-node-115.bin (SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).

The behaviour: the builder 0x5fd0180 fills a 0xb8-byte OptionTypeInfo
record for a custom shared_ptr SystemClock option (type 22) and
installs it into out through the record-copy helper 0x5e332c0. The
two create hooks live at +0x18/+0x20: the std::function manager
0x5fcc660 and the invoker 0x5fd4c30, both resolved through GOT
RELATIVE slots. The manager answers the std::function manager ops;
the invoker either takes the "id" fast path (release the destination
shared_ptr and return an empty Status) or forwards to the
create-by-name host 0x5fd46c0, which resolves the name against the
current clock (function-local static accessor 0x5fe2680, a
PosixClock) and otherwise creates the default clock through the
registry translator (by contract, open PR #3440) and the
name-to-clock factory helper 0x5fd4080 (by contract). The host's
name dispatch compares vtable slots 0x80/0x90 against the
default implementations 0x5d2e770 (the name predicate: input
equals the slot-0x70 or slot-0x90 name) and 0x5d2ca10 (returns
the empty string); both were read in full.

The sibling Statistics builder 0x6071520 (open PR #3685) writes the
same record field map but installs it field-wise instead of through
the copy helper; the SliceTransform sibling builder 0x6083a90 shares
this builder's copy-helper install shape and is a separate work item.

Unknowns kept separate from pinned facts (see the packet README):
the semantic names of the invoker's id-string / name-string args
beyond their observed roles, and the translator / factory /
registry contracts cited by contract only.
"""

_MASK64 = (1 << 64) - 1


def _is_null_qword(value):
    # Pointer qwords the target actually tests (Status state,
    # shared_ptr obj/control blocks, std::function managers and the
    # second clock name) read an exact-int spelling wrapping to 0 as
    # the same null as None; opaque tokens stay live. Required storage
    # and inline members are not normalized.
    return value is None or (type(value) is int
                             and value & _MASK64 == 0)


def _low_byte_set(value):
    # cmpb / test %al,%al read only the low byte of the operand.
    if type(value) is int:
        return value & 0xFF != 0
    return bool(value)


TYPE_CUSTOM_SHARED_PTR = 22
RECORD_SIZE = 0xB8

BUILDER = 0x5FD0180
MANAGER = 0x5FCC660
INVOKER = 0x5FD4C30
CREATE_HOST = 0x5FD46C0
ACCESSOR = 0x5FE2680
DEFAULT_INIT = 0x5FD20D0
STATUS_MOVE = 0x5FCDF70
COPY_HELPER = 0x5E332C0
FACTORY_HELPER = 0x5FD4080

# Address of the lambda typeinfo object; its vtable is
# __cxxabiv1::__class_type_info + 0x10 and its name string lives at
# 0x972460 (see the packet relocations.txt).
TYPEINFO_OBJECT = 0x64CDA00
TYPEINFO_NAME = 0x972460

# Packed use/weak-count value meaning use == 1 and weak == 1.
PACKED_LAST = 0x100000001

# The default clock's tables (see the packet relocations.txt).
POSIX_CLOCK_TABLE = 0x64CE930
POSIX_CLOCK_CONTROL_TABLE = 0x64CED00

# The host's name-dispatch sentinels (RELATIVE-resolved globals).
SENTINEL_SLOT_0X80 = 0x5D2E770
SENTINEL_SLOT_0X90 = 0x5D2CA10

# The atomicity selector byte for the counted use-count bump.
ATOMICITY_SELECTOR = 0x64ED290


def build_record(offset, verification, flags):
    """The 0xb8-byte record 0x5fd0180 writes (as a stack temporary).

    Field map (offsets are bytes from the record start):
      +0x00  offset        (esi)
      +0x04  padding       (NEVER written by the builder or the copy
                           helper; its content is indeterminate)
      +0x08  zero (16 bytes)
      +0x18  manager       0x5fcc660 (GOT 0x64ed8d0)
      +0x20  invoker       0x5fd4c30 (GOT 0x64ed958)
      +0x28  zero (up to +0xa8)
      +0xa8  type          22 (custom shared_ptr kind)
      +0xac  verification  (edx)
      +0xb0  flags         (ecx | 0x400, OptionTypeFlags::kShared)
    The builder first fills this stack temporary at rsp+0x20 and
    then installs it into out with the record-copy helper 0x5e332c0
    (site 0x5fd0266). The only manager call the builder emits after
    the copy (out+0x8, temp+0x8, op 3) is a proven no-op, see
    builder_temp_cleanup().
    """
    record = {"+0x00": offset & 0xFFFFFFFF}
    for off in range(0x08, 0x18, 8):
        record["+%#04x" % off] = 0
    record["+0x18"] = MANAGER
    record["+0x20"] = INVOKER
    for off in range(0x28, 0xA8, 8):
        record["+%#04x" % off] = 0
    record["+0xa8"] = TYPE_CUSTOM_SHARED_PTR
    record["+0xac"] = verification & 0xFFFFFFFF
    # 0x5fd0189 or ch, 4 precedes the dword store at 0x5fd024c.
    record["+0xb0"] = (flags | 0x400) & 0xFFFFFFFF
    return record


def builder_temp_cleanup():
    """The cleanup the builder runs after the copy (sites 0x5fd0280
    and 0x5fd0285).

    The manager call with op 3 (destroy_functor) on the temporary's
    functor storage returns 0 without touching memory (the lambda
    captures nothing), and the record destructor 0x5d3f950 is a
    no-op here because the functor members at +0x58/+0x78/+0x98 are
    all zero. Returns the manager's return code (0) and the (empty)
    list of writes.
    """
    return 0, []


def manager(op, functor_ptr=None):
    """The std::function manager 0x5fcc660.

    op 0 (get_type_info):  *(out) = 0x64cda00, the lambda typeinfo.
    op 1 (get_functor_ptr): *(out) = functor_ptr.
    op 2 (clone_functor) / op 3 (destroy_functor) / anything else:
    no-op, returns 0 (the lambda is empty: nothing to copy or free).
    Returns (written_value_or_None, return_code).
    """
    # 0x5fcc664 test %edx,%edx and 0x5fcc668 cmp $0x1,%edx: the op
    # is a dword, so the bits above 31 select nothing.
    if type(op) is not int:
        raise ValueError("manager op must be an exact integer")
    op &= 0xFFFFFFFF
    if op == 0:
        return TYPEINFO_OBJECT, 0
    if op == 1:
        return functor_ptr, 0
    return None, 0


def copy_record(out, src):
    """The record-copy helper 0x5e332c0 (OptionTypeInfo
    copy-assignment).

    src may be the flat temporary from build_record() or the expanded
    representation used by out. In the latter, each inline member is
    a dict {"functor": ..., "manager": addr-or-None, "invoker": addr-or-None}.
    The flat form models the captureless SystemClock builder only.
    The helper copies the offset, then for
    each member: zeroes the destination member, clones it through
    the source member's manager with op 2 when the manager is
    non-null, and copies the manager+invoker pair. It then copies
    type+verification (8 bytes at +0xa8) and flags (4 bytes at
    +0xb0). The +0x04 padding dword is never written. Returns out.
    """
    # Every field read below is validated before out is
    # touched: a src missing a late field used to half-write
    # the destination and then crash raw with KeyError.
    if type(out) is not dict or type(src) is not dict:
        raise ValueError('copy_record requires exact dict records')
    for _k in ['+0x00'] + ['+0x%02x' % _o for _o in range(0x08,0xA8,0x20)] + ['+0xa8','+0xac','+0xb0']:
        if _k not in src:
            raise ValueError('copy_record src is missing field %r' % _k)
        _v = src[_k]
        if _k.startswith('+0x') and _o if False else False:
            pass
    for _o in range(0x08,0xA8,0x20):
        _v = src['+0x%02x' % _o]
        if not isinstance(_v,dict) and ('+0x%02x' % (_o+16)) not in src:
            raise ValueError('copy_record src is missing manager field')
        if not isinstance(_v,dict) and not _is_null_qword(src['+0x%02x' % (_o+16)]) and ('+0x%02x' % (_o+24)) not in src:
            raise ValueError('copy_record src is missing invoker field')
    out["+0x00"] = (src["+0x00"] & 0xFFFFFFFF
                    if isinstance(src["+0x00"], int) else src["+0x00"])
    for off in range(0x08, 0xA8, 0x20):
        m = f"+0x{off:02x}"
        out[m] = {"functor": None, "manager": None, "invoker": None}
        # Each source member is inline record storage, not a pointer the
        # helper tests. Its manager qword is read directly at 0x5e332de,
        # 0x5e3330e, 0x5e3334a, 0x5e33386 and 0x5e333c5; only that manager
        # is null-tested (first at 0x5e332ee).
        src_member = src[m]
        if isinstance(src_member, dict):
            if not _is_null_qword(src_member.get("manager")):
                manager(2)
                out[m] = dict(src_member)
            continue
        # At 0x5fd0266 the flat temporary has two zero data words,
        # followed by manager and invoker. A zero data word does not
        # indicate absence. Only a live manager reaches the pair load.
        hook = src[f"+0x{off + 16:02x}"]
        if not _is_null_qword(hook):
            manager(2)
            out[m]["manager"] = hook
            out[m]["invoker"] = src[f"+0x{off + 24:02x}"]
    out["+0xa8"] = (src["+0xa8"] & 0xFFFFFFFF
                    if isinstance(src["+0xa8"], int) else src["+0xa8"])
    out["+0xac"] = (src["+0xac"] & 0xFFFFFFFF
                    if isinstance(src["+0xac"], int) else src["+0xac"])
    out["+0xb0"] = (src["+0xb0"] & 0xFFFFFFFF
                    if isinstance(src["+0xb0"], int) else src["+0xb0"])
    return out


class Status:
    """A 16-byte RocksDB Status: code byte at +0x00, subcode and
    severity bytes at +0x01..+0x05, state pointer qword at +0x08."""

    def __init__(self, code=0, subcode=0, state=None):
        self.code = code
        self.subcode = subcode
        self.state = state

    @classmethod
    def empty(cls):
        return cls(0, 0, None)

    def is_empty(self):
        return (self.code == 0 and self.subcode == 0
                and _is_null_qword(self.state))

    def __repr__(self):
        return "Status(code=%d, subcode=%d, state=%r)" % (
            self.code, self.subcode, self.state)


def status_move(dst, src):
    """The Status move-assignment 0x5fcdf70 (dst = std::move(src)).

    dst == src returns dst at once. Otherwise: copy bytes 0..5 from
    src to dst, zeroing src bytes 0..5 (the code byte is cleared at
    0x5fcdf86); move the state pointer from src to dst, freeing dst's
    old state when non-null; src state becomes null. Returns dst.
    """
    if dst is src:
        return dst
    # 0x5fcdf7d..0x5fcdf89: movzbl (%rsi),%eax; mov %al,(%rdi) and
    # movzbl 0x1(%rsi),%eax; mov %al,0x1(%rdi) copy both code and subcode
    # as single unsigned bytes.
    dst.code, dst.subcode = src.code & 0xFF, src.subcode & 0xFF
    old_state = dst.state
    dst.state = src.state
    src.code = 0
    src.subcode = 0
    src.state = None
    if not _is_null_qword(old_state):
        del old_state
    return dst


class CountedBase:
    """A shared_ptr control block: vtable slots 0x10 (dispose) and
    0x18 (destroy), packed use/weak counts at +0x08."""

    def __init__(self, use=1, weak=1, dispose=None, destroy=None):
        self.use = use
        self.weak = weak
        self.dispose = dispose or (lambda cb: None)
        self.destroy = destroy or (lambda cb: None)
        self.disposed = False
        self.destroyed = False

    def packed(self):
        return ((self.weak & 0xFFFFFFFF) << 32) | (self.use & 0xFFFFFFFF)

    def release(self, selector_zero, dispose_fn=None):
        """The counted release _M_release 0x5d350c0 (pinned by open
        PR #3674).

        packed == 0x100000001: zero the counts, call dispose (vtable
        slot 0x10) then destroy (vtable slot 0x18). Otherwise
        decrement the use count (lock xadd when the 0x64ed290
        selector byte is 0, plain decrement otherwise); when the old
        use-count was 1, call dispose_fn (or the default 0x5d35070
        cold path: dispose, then reload/decrement weak_count and call
        destroy if old weak was 1). Returns True when the object was
        disposed, else False.
        """
        if self.packed() == PACKED_LAST:
            self.use = 0
            self.weak = 0
            self.dispose(self)
            self.disposed = True
            self.destroy(self)
            self.destroyed = True
            return True
        old_use = self.use & 0xFFFFFFFF
        # selector_zero only chooses the atomic vs plain decrement;
        # the resulting count is the same either way.
        self.use = (old_use - 1) & 0xFFFFFFFF
        if old_use == 1:
            if dispose_fn is not None:
                dispose_fn(self)
                self.disposed = True
            else:
                # 0x5d350c0 -> 0x5d35070 (_M_release_last_use_cold): call
                # _M_dispose (*0x10), then reload and decrement 32-bit
                # weak_count (+0x0c) and call _M_destroy (*0x18) iff old_weak == 1.
                self.dispose(self)
                self.disposed = True
                old_weak = self.weak & 0xFFFFFFFF
                self.weak = (old_weak - 1) & 0xFFFFFFFF
                if old_weak == 1:
                    self.destroy(self)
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


class Clock:
    """A SystemClock object as the create host sees it.

    name_70: the name vtable slot 0x70 returns; the default predicate
        requires it to be valid for strlen, with no intervening null test.
    name_90: the name vtable slot 0x90 returns (or None).
    predicate_80: what vtable slot 0x80 returns for a name, or
        None when the slot equals the default implementation
        (SENTINEL_SLOT_0X80) and is skipped.
    slot_90_is_default: True when vtable slot 0x90 equals the
        default implementation (SENTINEL_SLOT_0X90).
    """

    def __init__(self, name_70=None, name_90=None, predicate_80=None,
                 slot_90_is_default=False):
        self.name_70 = name_70
        self.name_90 = name_90
        self.predicate_80 = predicate_80
        self.slot_90_is_default = slot_90_is_default


class ClockAccessor:
    """The function-local-static accessor 0x5fe2680.

    guard: the __cxa_guard byte at 0x6504c98. static_control: the
    static at 0x6504ca0 (the control-block pointer, None before
    initialization). The slow path allocates the 0x10-byte control
    block and the 0x30-byte combined allocation whose PosixClock
    object sits at +0x10 (table 0x64ce930, packed counts
    0x100000001 copied from the global at 0x459b20). current()
    returns the control block.
    """

    def __init__(self):
        self.guard = False
        self.static_control = None
        self._static_slot = None

    def current(self):
        if self.guard:
            return self.static_control, self._static_slot
        control = CountedBase(use=1, weak=1)
        clock = Clock(name_70=b"SystemClock", name_90=None,
                      predicate_80=None, slot_90_is_default=True)
        slot = SharedPtr(obj=clock, control=control)
        self.static_control = control
        self._static_slot = slot
        self.guard = True
        return control, slot


def default_init(registry):
    """The pthread_once initializer 0x5fd20d0.

    Builds the "TimeEmulatedSystemClock" name string, allocates the
    0x30-byte registry entry and the 0x70-byte clock object (table
    0x64d8ec0+0x10, byte +0x48 = 1), and inserts the entry into the
    mutex-guarded registry under the name "SystemClock". The registry
    structure and the 0x5fcd890 / 0x61f8b60 / 0x5fcd6f0 / 0x5fd1da0 /
    0x61f8700 contracts are open; only the allocation sizes, the
    table pointer, the two name literals and the lock/insert/unlock
    shape are pinned. Returns the name under which the clock was
    registered.
    """
    _built_name = b"TimeEmulatedSystemClock"
    clock = Clock(name_70=b"SystemClock", name_90=None,
                  predicate_80=None, slot_90_is_default=True)
    registry[b"SystemClock"] = clock
    return b"SystemClock"


def _cstr_bytes(value):
    """Truncate a const char* byte string at the first NUL byte per strlen@plt."""
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).split(b"\x00", 1)[0]
    if isinstance(value, str):
        return value.split("\x00", 1)[0]
    return value


def default_slot_0x80_predicate(clock, name_string):
    """The default slot-0x80 name predicate 0x5d2e770 (FDE
    0x5d2e770..0x5d2e832), read in full.

    Returns False for an empty input name; otherwise True when the
    input equals the clock's slot-0x70 name (strlen + memcmp) or,
    failing that, its slot-0x90 name (null -> False; strlen +
    memcmp); otherwise False. The create host inlines exactly this
    logic when the clock's slot 0x80 is this default. Slot 0x70 is
    called at 0x5d2e792 and its result goes directly to strlen at
    0x5d2e79f; only the slot-0x90 result has a null test (0x5d2e7b9).
    """
    if len(name_string) == 0:
        return False
    if name_string == _cstr_bytes(clock.name_70):
        return True
    if (not _is_null_qword(clock.name_90)
            and name_string == _cstr_bytes(clock.name_90)):
        return True
    return False


def default_slot_0x90_name():
    """The default slot-0x90 name getter 0x5d2ca10 (FDE
    0x5d2ca10..0x5d2ca1c): 7 bytes, lea of the empty string at
    0x4376fd and ret. The default second name is empty."""
    return b""


def _reset_slot(slot, selector_zero, dispose_fn):
    # The destination is dereferenced unconditionally. Both 0x5fd4c99
    # and 0x5fd494b zero all 16 bytes before the old-control tests at
    # 0x5fd4c9c and 0x5fd4950 respectively.
    control = slot.control
    slot.obj = None
    slot.control = None
    if not _is_null_qword(control):
        control.release(selector_zero, dispose_fn)


def invoker(out, config_options, id_string, name_string, dest, create_host,
            selector_zero=True, dispose_fn=None):
    """The std::function _M_invoke 0x5fd4c30.

    out: Status to fill (returned). config_options: passed through
    to the create host as its 2nd arg. id_string (rcx): a string
    whose length must be 2 and whose first two bytes are "id" for the
    fast path. name_string (r8): the factory name handed to the
    create host. dest (r9): pointer to the destination shared_ptr
    slot. create_host: callable modelling 0x5fd46c0 (pinned below).

    Fast path (id_string == b"id" and name_string == b""): release
    the shared_ptr at *dest (zero the slot, release its control
    block via _M_release 0x5d350c0 — unlike the Statistics invoker,
    this invoker does not inline the packed fast path; it lives
    inside _M_release, pinned by open PR #3674), write an empty
    Status to out, return out. Otherwise forward to the create host
    as (out, config_options, name_string, *dest) and return out.
    """
    if (len(id_string) == 2 and id_string[:2] == b"id"
            and len(name_string) == 0):
        _reset_slot(dest[0], selector_zero, dispose_fn)
        out.code, out.subcode, out.state = 0, 0, None
        return out
    create_host(out, config_options, name_string, dest[0])
    return out


def create_host(out, config_options, name_string, slot, current_slot,
                translator, factory, second_translator,
                error_status_builder=None, selector_zero=True):
    """The create-by-name host 0x5fd46c0.

    out: Status to fill (returned). config_options: a dict with key
    "byte_1" (the byte at config_options+1 whose meaning is open).
    name_string: the name to resolve. slot: the destination
    shared_ptr slot. current_slot: the current clock's SharedPtr
    (from the accessor 0x5fe2680; the host bumps its use count on
    load). translator: callable (config_options, name_string) ->
    (Status, translated_name, option_count) modelling GetOptionsMap
    at 0x609e510. The count is a qword, with None retained for an
    empty map in old fixtures. factory:
    callable (config_field, translated_name, slot) -> Status
    modelling the name-to-clock factory helper 0x5fd4080 (by
    contract). second_translator: callable (Status, config_options,
    dest_obj, current_obj) -> Status modelling 0x609e2d0 (by
    contract). error_status_builder: callable (code, message, detail)
    -> Status modelling 0x61cf670 (by contract).

    Dispatch: slot-0x80 predicate (when it differs from the default
    implementation) decides first; an empty name goes to the default
    path; slot-0x70's name matching adopts; slot-0x90's name (when
    it differs from the default implementation) matching adopts;
    otherwise the default path. Adopt installs the current clock
    into slot (releasing the old control when it differs) and writes
    an empty Status. The default path runs pthread_once (0x5fd20d0)
    and the translator, then: translator Status code != 0 -> out =
    move(translator Status); code == 0 and translated name non-empty
    -> factory + Status normalization. With an empty ID, a nonempty
    options map returns NotSupported. An empty map clears the slot.
    """
    # 0x5fd46f9..0x5fd4719 holds the original pair across callbacks.
    saved = SharedPtr(current_slot.obj, current_slot.control)
    current = saved.obj
    control = saved.control
    if not _is_null_qword(control):
        control.use = (control.use + 1) & 0xFFFFFFFF
    # A custom predicate returns directly to adoption or translation.
    # Only the inlined default predicate reads the two names.
    if current.predicate_80 is not None:
        # 0x5fd4990 test %al,%al
        adopt = _low_byte_set(current.predicate_80(name_string))
    else:
        # 0x5fd4750 and 0x5fd4a40 measure Name()/NickName() (const char*)
        # with strlen@plt before comparing against std::string name_string.
        adopt = bool(name_string) and (
            name_string == _cstr_bytes(current.name_70) or
            (not current.slot_90_is_default and
             not _is_null_qword(current.name_90)
             and name_string == _cstr_bytes(current.name_90)))
    if adopt:
        result = _adopt(out, slot, saved, selector_zero)
    else:
        result = _default_path(out, config_options, name_string, slot,
                               saved, translator, factory, second_translator,
                               error_status_builder, selector_zero)
    # 0x5fd48ec..0x5fd48f9 is common to all normal returns.
    if not _is_null_qword(control):
        control.release(selector_zero)
    return result


def _adopt(out, slot, current_slot, selector_zero):
    old = slot.control
    new = current_slot.control
    slot.obj = current_slot.obj
    # The old control is visible during its release at 0x5fd49c3.
    if old is not new and not (_is_null_qword(old) and _is_null_qword(new)):
        if not _is_null_qword(new):
            new.use = (new.use + 1) & 0xFFFFFFFF
        if not _is_null_qword(old):
            old.release(selector_zero)
        slot.control = new
    out.code, out.subcode, out.state = 0, 0, None
    return out


def _default_path(out, config_options, name_string, slot, current_slot,
                  translator, factory, second_translator,
                  error_status_builder, selector_zero):
    trans_status, translated_name, option_count = translator(
        config_options, name_string)
    # 0x5fd489f cmpb $0x0,0x20(%rsp)
    if trans_status.code & 0xFF:
        return status_move(out, trans_status)
    if len(translated_name) != 0:
        factory_status = factory(config_options.get("field_0x40"),
                                 translated_name, slot)
        intermediate = Status()
        status_move(intermediate, factory_status)
        # 0x5fd4ac9 cmpb $0x0,0x1(%r14); 0x5fd4ad9 cmp $0x3,%al
        if intermediate.code == 3 \
                and _low_byte_set(config_options.get("byte_1")):
            out.code, out.subcode, out.state = 0, 0, None
            return out
        if intermediate.code == 0:
            second = second_translator(intermediate, config_options,
                                       slot.obj, current_slot.obj)
            status_move(intermediate, second)
        return status_move(out, intermediate)
    # R9 = rsp+0x50 at GetOptionsMap. The test at 0x5fd4937 reads
    # map +0x18 only after success and an empty ID. The second Slice
    # at rsp+0x40 has length zero at 0x5fd4bb7.
    if option_count is not None and type(option_count) is not int:
        raise ValueError("option_count must be an integer")
    if option_count is not None and option_count & _MASK64:
        message = b"Cannot reset object "
        if error_status_builder is not None:
            err = error_status_builder(3, message, b"")
        else:
            err = Status(code=3, state=message)
        # The status constructor writes the caller's result directly.
        out.code, out.subcode, out.state = err.code, err.subcode, err.state
        return out
    _reset_slot(slot, selector_zero, None)
    out.code, out.subcode, out.state = 0, 0, None
    return out
