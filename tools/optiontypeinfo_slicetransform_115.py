"""Model of the node #115 OptionTypeInfo::AsCustomSharedPtr<SliceTransform>
builder (0x6083a90) and its create hooks (manager 0x607d190, invoker
0x60809e0, create host 0x61ca3d0, registry find 0x61c9d70, once
initializer 0x61ccfa0).

Pinned against work/hl-node-115.bin (SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).
The record layout, the copy helper, the Status move and the
counted-release shape are shared with the SystemClock sibling
(open PR #3715); the create host's dispatch is this builder's own:
translator -> registry find -> entry factory -> shared_ptr install,
with the three code-4 error arms.
"""

MANAGER = 0x607D190
INVOKER = 0x60809E0
TYPEINFO = 0x64D3018
TYPEINFO_NAME = 0x976100
COPY_HELPER = 0x5E332C0
RECORD_DTOR = 0x5D3F950
RELEASE = 0x5D350C0
DISPOSE_HELPER = 0x5D35070
TRANSLATOR = 0x609E510
SECOND_TRANSLATOR = 0x609E2D0
STATUS_BUILDER = 0x61CF670
REGISTRY_FIND = 0x61C9D70
DEFAULT_INIT = 0x61CCFA0
CONTROL_TABLE = 0x64D7888
CONTROL_TYPEINFO = 0x64D75C0
CONTROL_TYPEINFO_NAME = 0x97E600
PACKED_COUNTS = 0x100000001
ONCE_CONTROL = 0x6508928
ATOMICITY_SELECTOR = 0x64ED290
HASH_SEED = 0xC70F6907
HASH_THRESHOLD = 0x14
TYPE_NAME = b"SliceTransform"


MASK64 = (1 << 64) - 1


def _is_null_qword(value):
    return value is None or (type(value) is int and (value & MASK64) == 0)


def _exact(value, name, mask=MASK64):
    # A native field read exactly: bool/float spellings never
    # alias, wide values wrap to the field width.
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value & mask


def _bytes(value, name):
    # Exact buffer types only: a bytes/bytearray subclass can
    # override __bytes__ and substitute a different registry/id/name buffer
    # than the buffer it was constructed with.
    if type(value) in (bytes, bytearray):
        return bytes(value)
    if type(value) is memoryview:
        if value.ndim != 1 or not value.c_contiguous:
            # cast("B") flattens a multi-dimensional (or 0-d)
            # C-contiguous view into a 1-D byte string nobody
            # supplied flat; only a contiguous 1-D view spells
            # the buffer (a wide-format 1-D view still measures
            # in underlying bytes).
            raise ValueError("%s must be a contiguous byte buffer" % name)
        try:
            return value.cast("B").tobytes()
        except (TypeError, ValueError):
            raise ValueError("%s must be a contiguous byte buffer" % name)
    raise ValueError("%s must be a bytes-like buffer" % name)


def build_record(offset, verification, flags):
    """The 0xb8-byte record the builder 0x6083a90 writes.

    The +0x04 padding dword is never written by the builder or by
    the copy helper, so it is absent from the model.
    """
    return {
        "+0x00": _exact(offset, "record offset", 0xFFFFFFFF),
        "+0x08": 0,
        "+0x10": 0,
        "+0x18": MANAGER,
        "+0x20": INVOKER,
        "+0x28": 0,
        "+0x30": 0,
        "+0x38": 0,
        "+0x40": 0,
        "+0x48": 0,
        "+0x50": 0,
        "+0x58": 0,
        "+0x60": 0,
        "+0x68": 0,
        "+0x70": 0,
        "+0x78": 0,
        "+0x80": 0,
        "+0x88": 0,
        "+0x90": 0,
        "+0x98": 0,
        "+0xa0": 0,
        "+0xa8": 22,
        "+0xac": _exact(verification, "verification", 0xFFFFFFFF),
        # 0x6083a99 or $0x4,%ch precedes the dword store at
        # 0x6083b5c: the builder always sets 0x400 (kShared).
        "+0xb0": _exact(flags, "flags", 0xFFFFFFFF) | 0x400,
    }


def builder_temp_cleanup():
    """The builder's normal-path cleanup (sites 0x6083b90..0x6083c19).

    Six manager-op-3 destroys: the stack functor, then each of the
    temporary record's five std::function members in turn. Every one
    is a proven no-op: the lambda captures nothing (its manager's op
    3 returns 0 without touching memory) and the other four members
    are zero. The record destructor 0x5d3f950 runs only on the
    landing pad. Returns (code, writes): the builder writes nothing
    after the copy.
    """
    return 0, []


def manager(op, functor_ptr=None):
    """The std::function manager 0x607d190.

    Op 0 returns the typeinfo object 0x64d3018; op 1 copies the
    functor pointer; ops 2 (clone), 3 (destroy) and anything else
    return 0 without touching memory.
    """
    op = _exact(op, "manager op", 0xFFFFFFFF)
    if op == 0:
        return TYPEINFO, 0
    if op == 1:
        return (None if functor_ptr is None
                else _exact(functor_ptr, "functor pointer")), 0
    return None, 0


def copy_record(out, src):
    """The record-copy helper 0x5e332c0, as pinned by open PR #3715.

    Copies the 4-byte offset, then for each of the five
    std::function members (+0x08/+0x28/+0x48/+0x68/+0x88) zeroes
    the destination member, clones it through the source member's
    manager with op 2 when the manager is non-null, and copies the
    manager+invoker pair; then copies type+verification (8 bytes at
    +0xa8) and flags (4 bytes at +0xb0). The +0x04 padding is never
    written.
    """
    if type(out) is not dict or type(src) is not dict:
        raise ValueError("record copy needs exact record dicts")
    # Validate the whole source record into a plan before
    # writing any destination field.
    plan = {"+0x00": _exact(src["+0x00"], "record offset", 0xFFFFFFFF)}
    # Each std::function member is 0x20 bytes: functor qwords at
    # base/base+8, manager at base+0x10, invoker at base+0x18 -- the
    # flat layout build_record writes (e.g. manager +0x18 / invoker
    # +0x20 for the first member). Accept that flat layout as well as
    # a member dict at base, and write both views back consistently;
    # previously the first member's flat manager/invoker were neither
    # read nor written, so copying a built record dropped them and
    # left whatever stale pair the destination already held.
    for base in (0x08, 0x28, 0x48, 0x68, 0x88):
        member = "+0x%02x" % base
        manager_key = "+0x%02x" % (base + 0x10)
        invoker_key = "+0x%02x" % (base + 0x18)
        src_member = src.get(member, 0)
        if isinstance(src_member, dict):
            functor = src_member.get("functor")
            manager_v = src_member.get("manager")
            invoker_v = src_member.get("invoker")
        elif type(src_member) is int:
            functor = src_member
            manager_v = src.get(manager_key, 0)
            invoker_v = src.get(invoker_key, 0)
        else:
            raise ValueError("record member must be a function record")
        if _is_null_qword(manager_v):
            plan[member] = {"functor": None, "manager": None,
                            "invoker": None}
            plan[manager_key] = 0
            plan[invoker_key] = 0
        else:
            plan[member] = {
                "functor": (None if functor is None
                            else _exact(functor, "functor")),
                "manager": _exact(manager_v, "manager"),
                "invoker": _exact(invoker_v, "invoker")}
            plan[manager_key] = plan[member]["manager"]
            plan[invoker_key] = plan[member]["invoker"]
    for field in ("+0x10", "+0x30", "+0x50", "+0x70", "+0x90"):
        plan[field] = _exact(src.get(field, 0), "record field")
    plan["+0xa8"] = _exact(src["+0xa8"], "record type", 0xFFFFFFFF)
    plan["+0xac"] = _exact(src["+0xac"], "verification", 0xFFFFFFFF)
    plan["+0xb0"] = _exact(src["+0xb0"], "flags", 0xFFFFFFFF)
    for member in ("+0x08", "+0x28", "+0x48", "+0x68", "+0x88"):
        if plan[member]["manager"] is not None:
            manager(2)
    out.update(plan)
    return out


class Status:
    """A RocksDB Status: (code, subcode, state-string-or-None)."""

    def __init__(self, code=0, subcode=0, state=None):
        self.code = _exact(code, "status code", 0xFF)
        self.subcode = _exact(subcode, "status subcode", 0xFF)
        if _is_null_qword(state):
            state = None
        elif type(state) not in (str, bytes):
            raise ValueError("status state must be exact text/bytes")
        self.state = state

    def is_empty(self):
        return (_exact(self.code, "status code", 0xFF) == 0
                and _exact(self.subcode, "status subcode", 0xFF) == 0
                and _is_null_qword(self.state))

    def __repr__(self):
        return "Status(%d, %d, %r)" % (self.code, self.subcode, self.state)


def status_move(dst, src):
    """The Status move-assignment 0x5fcdf70, as pinned by #3715.

    Copies code and subcode, moves the state string, and zeroes the
    source's code (0x5fcdf86), subcode (0x5fcdf90) and state
    (0x5fcdfc0). A self-move is a no-op (0x5fcdf78).
    """
    if not isinstance(dst, Status) or not isinstance(src, Status):
        raise ValueError("status move needs Status values")
    if dst is src:
        return dst
    code = _exact(src.code, "status code", 0xFF)
    subcode = _exact(src.subcode, "status subcode", 0xFF)
    moved_state = None if _is_null_qword(src.state) else src.state
    if moved_state is not None and type(moved_state) not in (str, bytes):
        raise ValueError("status state must be exact text/bytes")
    dst.code = code
    dst.subcode = subcode
    dst.state = moved_state
    src.code = 0
    src.subcode = 0
    src.state = None
    return dst


def status_from_message(code, msg1, msg2):
    """The two-slice Status builder 0x61cf670 (by contract).

    Builds a Status with the given code, subcode 0, and a message
    made of the two slices joined by the builder's separator. The
    exact separator is the builder's business and is not pinned
    here; the model joins with a single space.
    """
    msg1 = _bytes(msg1, "first message slice")
    msg2 = _bytes(msg2, "second message slice")
    if msg1 and msg2:
        state = msg1 + b" " + msg2
    elif msg1:
        state = msg1
    else:
        state = msg2
    return Status(code=code, subcode=0, state=state)


class CountedBase:
    """A _Sp_counted_base control block: use/weak counts plus the
    dispose/destroy hooks the _M_release helper 0x5d350c0 calls."""

    def __init__(self, use=1, weak=1, dispose=None, destroy=None,
                 table=CONTROL_TABLE):
        self.use = _exact(use, "use count", 0xFFFFFFFF)
        self.weak = _exact(weak, "weak count", 0xFFFFFFFF)
        self.table = _exact(table, "control table")
        for hook in (dispose, destroy):
            if hook is not None and not callable(hook):
                raise ValueError("control hooks must be callable or None")
        self.dispose = dispose
        self.destroy = destroy
        self.disposed = False
        self.destroyed = False

    def packed(self):
        return (_exact(self.use, "use count", 0xFFFFFFFF)
                | (_exact(self.weak, "weak count", 0xFFFFFFFF) << 32))

    def release(self, selector_zero, dispose_helper=None):
        """_M_release 0x5d350c0, as pinned by open PR #3674.

        packed == 0x100000001: zero the counts, call dispose
        (vtable slot 0x10) then destroy (vtable slot 0x18).
        Otherwise decrement the use count (lock xadd when the
        0x64ed290 selector byte is 0, plain decrement otherwise);
        when the old use-count was 1, call dispose_helper (or the
        default 0x5d35070 _M_release_last_use_cold path: call
        _M_dispose via vtable +0x10, then reload/decrement 32-bit
        weak_count at +0x0c and call _M_destroy via vtable +0x18
        iff old_weak == 1). Returns True when the object was
        disposed, else False.
        """
        if type(selector_zero) is not bool:
            _exact(selector_zero, "selector", 0xFF)
        use = _exact(self.use, "use count", 0xFFFFFFFF)
        weak = _exact(self.weak, "weak count", 0xFFFFFFFF)
        if (use, weak) == (1, 1):
            # Hooks validate before the counts are zeroed.
            for hook in (self.dispose, self.destroy):
                if hook is not None and not callable(hook):
                    raise ValueError("control hooks must be callable")
            self.use = 0
            self.weak = 0
            self._dispose()
            self._destroy()
            return True
        if use == 1:
            if dispose_helper is not None:
                if not callable(dispose_helper):
                    raise ValueError("dispose helper must be callable")
            else:
                for hook in (self.dispose, self.destroy):
                    if hook is not None and not callable(hook):
                        raise ValueError("control hooks must be callable")
        old_use = use
        # selector_zero only chooses the atomic vs plain decrement;
        # the resulting count is the same either way.
        # The count is a dword, so a zero use count wraps.
        self.use = (old_use - 1) & 0xFFFFFFFF
        if old_use == 1:
            if dispose_helper is not None:
                dispose_helper(self)
                self.disposed = True
            else:
                # 0x5d35070 (_M_release_last_use_cold): call _M_dispose
                # (*0x10), then reload and decrement 32-bit weak_count
                # (+0x0c) and call _M_destroy (*0x18) iff old_weak == 1.
                self._dispose()
                old_weak = _exact(self.weak, "weak count", 0xFFFFFFFF)
                self.weak = (old_weak - 1) & 0xFFFFFFFF
                if old_weak == 1:
                    self._destroy()
            return True
        return False

    def _dispose(self):
        self.disposed = True
        if self.dispose is not None:
            self.dispose(self)

    def _destroy(self):
        self.destroyed = True
        if self.destroy is not None:
            self.destroy(self)


class SharedPtr:
    """A 16-byte shared_ptr slot: (object, control block)."""

    def __init__(self, obj=None, control=None):
        if _is_null_qword(obj):
            obj = None
        if _is_null_qword(control):
            control = None
        if (obj is None) != (control is None):
            raise ValueError("shared_ptr pair must be both set or empty")
        if control is not None and not isinstance(control, CountedBase):
            raise ValueError("control must be a CountedBase")
        self.obj = obj
        self.control = control

    def release(self):
        """Release this slot the way the invoker's "id" path and the
        host's empty-name path do: zero the slot, then _M_release
        the old control block when non-null."""
        control = None if _is_null_qword(self.control) else self.control
        if control is not None and not isinstance(control, CountedBase):
            raise ValueError("control must be a CountedBase")
        self.obj = None
        self.control = None
        if control is not None:
            control.release(True)


def invoker(out, config_options, id_string, name_string, dest, host):
    """The std::function _M_invoke 0x60809e0.

    If the id string is exactly b"id" and the name is empty, release
    the destination shared_ptr and return an empty Status without
    calling the host. Otherwise forward to the create host with
    (out, config_options, name_string, *dest_slot) and return out.
    The functor argument is discarded: the lambda is empty.
    """
    id_string = _bytes(id_string, "id string")
    name_string = _bytes(name_string, "name string")
    if not isinstance(out, Status):
        raise ValueError("out must be a Status")
    if type(dest) is not list or len(dest) != 1 \
            or not isinstance(dest[0], SharedPtr):
        raise ValueError("dest must hold one SharedPtr slot")
    if id_string == b"id" and len(name_string) == 0:
        dest[0].release()
        out.code, out.subcode, out.state = 0, 0, None
        return out
    if not callable(host):
        raise ValueError("host must be callable")
    host(out, config_options, name_string, dest[0])
    return out


def _validate_buckets(buckets):
    if type(buckets) is not list:
        raise ValueError("buckets must be the exact bucket list")
    out = []
    for type_name, entries in buckets:
        if type(entries) is not list:
            raise ValueError("registry entries must be the exact list")
        checked = []
        for predicate, functor in entries:
            if not callable(predicate):
                raise ValueError("registry predicate must be callable")
            checked.append((predicate, functor))
        out.append((_bytes(type_name, "type name"), checked))
    return out


class Registry:
    """The registry the find 0x61c9d70 walks.

    buckets: a list of type nodes, in registry order (the binary
    walks them backwards). Each type node is (type_name, entries)
    where entries is a list of (predicate, functor) pairs.
    parent: the fallback registry, or None.
    """

    def __init__(self, buckets=None, parent=None):
        if _is_null_qword(parent):
            parent = None
        elif not isinstance(parent, Registry):
            raise ValueError("parent must be a Registry or None")
        self.buckets = _validate_buckets([] if buckets is None else buckets)
        self.parent = parent


def find_registry(registry, key):
    """The registry find 0x61c9d70.

    Returns the create functor of the first entry whose predicate
    matches the key inside a "SliceTransform" type node, or None
    when nothing matches (the out std::function stays zeroed). A
    type node without a matching entry does not end the walk. If
    the local registry is exhausted, the find recurses into the
    parent registry. The binary switches to a hash lookup when a
    bucket holds more than HASH_THRESHOLD (0x14) entries; the
    observable result (first predicate match in the matched type
    node) is the same, so the model uses one scan.
    """
    key = _bytes(key, "registry key")
    reg = registry
    seen = set()
    while not _is_null_qword(reg):
        if not isinstance(reg, Registry) or id(reg) in seen:
            raise ValueError("cyclic or malformed registry chain")
        seen.add(id(reg))
        for type_name, entries in reversed(_validate_buckets(reg.buckets)):
            if type_name != TYPE_NAME:
                continue
            for predicate, functor in entries:
                if predicate(key):
                    return functor
            # No entry matched: 0x61c9fb2 leaves the function empty
            # and 0x61c9ef8 falls through to the next library.
        reg = reg.parent
    return None


def create_host(out, config_options, name, dest, translator, registry,
                second_translator, error_status_builder=status_from_message):
    """The create-by-name host 0x61ca3d0.

    translator(cfg, name, dest_obj) -> (status, translated_name) or
        (status, translated_name, options):
        the registry translator 0x609e510 (by contract). The optional
        third element models the unordered_map at 0xb0(%rsp) (either a
        dict or its exact u64 element count at 0xc8(%rsp)); omitting it
        defaults to an empty options map (count 0).
    registry: the Registry the find 0x61c9d70 walks.
    second_translator(intermediate, cfg, obj, options) -> Status:
        the second translator 0x609e2d0 (by contract), receiving the
        translated options map (0x8(%rsp) -> 0xb0(%rsp)) as its fourth
        argument (0x61ca9bc).
    error_status_builder(code, msg1, msg2) -> Status: the
        two-slice Status builder 0x61cf670 (by contract).

    config_options is a dict; its "byte_1" field is the byte at
    config_options+1 the host reads in the Status normalization
    branch.
    """
    # pthread_once over 0x6508928 runs the initializer 0x61ccfa0
    # before anything else; the model takes the registry as already
    # initialized.
    # Every slot/callback validates before the translator runs.
    if not isinstance(out, Status) or not isinstance(dest, SharedPtr):
        raise ValueError("out/dest must be Status/SharedPtr slots")
    if type(config_options) is not dict:
        raise ValueError("config_options must be the exact config dict")
    name = _bytes(name, "name")
    for callback in (translator, second_translator,
                     error_status_builder):
        if not callable(callback):
            raise ValueError("host callbacks must be callable")
    if not isinstance(registry, Registry):
        raise ValueError("registry must be a Registry")
    raw_trans = translator(config_options, name, dest.obj)
    if type(raw_trans) is not tuple or len(raw_trans) not in (2, 3):
        raise ValueError(
            "translator must return (status, translated) or "
            "(status, translated, options)")
    if len(raw_trans) == 2:
        trans_status, translated = raw_trans
        options = {}
        option_count = 0
    else:
        trans_status, translated, options = raw_trans
        if type(options) is dict:
            option_count = len(options)
        else:
            option_count = _exact(options, "option_count", (1 << 64) - 1)
    if not isinstance(trans_status, Status):
        raise ValueError("translator must return a Status")
    if _exact(trans_status.code, "status code", 0xFF) != 0:
        return status_move(out, trans_status)
    translated = _bytes(translated, "translated name")
    if not translated and option_count == 0:
        # 0x61ca54d..0x61ca55d: or options_map._M_element_count (0xc8(%rsp))
        # with translated.size() (0xf8(%rsp)); jump to 0x61ca900 only when
        # both are zero. 0x61ca900 releases dest and moves trans_status
        # (0x60(%rsp)) into out via 0x61ca7c4 / 0x61caa58.
        dest.release()
        return status_move(out, trans_status)
    functor = find_registry(registry, translated)
    intermediate = Status()
    if _is_null_qword(functor):
        # No registered factory: code 3 with the translated name.
        intermediate = error_status_builder(
            3, b"Could not load SliceTransform", translated)
        return _normalize(out, intermediate, config_options, dest,
                          second_translator, options)
    if not callable(functor):
        raise ValueError("registered factory must be callable")
    obj_slot = {"obj": None}
    detail = {"text": None}
    created = functor(translated, obj_slot, detail)
    if type(created) is not bool:
        raise ValueError("factory must return an exact bool")
    if not created:
        if detail["text"] is not None:
            detail["text"] = _bytes(detail["text"], "detail text")
        if detail["text"]:
            intermediate = error_status_builder(4, detail["text"], translated)
        else:
            intermediate = error_status_builder(
                4, b"Could not load SliceTransform", translated)
        # 0x61ca674 -> 0x61caa68 -> 0x61ca743..0x61ca74f: on a failed
        # factory call, 0x58(%rsp) (unique_ptr<SliceTransform>) was
        # never released; destroy any leftover object before _normalize.
        leftover = obj_slot.get("obj")
        obj_slot["obj"] = None
        if not _is_null_qword(leftover):
            destroy_fn = getattr(leftover, "destroy", None)
            if callable(destroy_fn):
                destroy_fn()
        return _normalize(out, intermediate, config_options, dest,
                          second_translator, options)
    if _is_null_qword(obj_slot["obj"]):
        intermediate = error_status_builder(
            4, b"Cannot make a shared SliceTransform from unguarded one ",
            translated)
        return _normalize(out, intermediate, config_options, dest,
                          second_translator, options)
    # Install: release 0x58(%rsp) (0x61ca688), allocate a 0x18-byte
    # control block with packed counts 0x100000001 and the
    # _Sp_counted_ptr<const SliceTransform*> table, install
    # {object, control} into dest, release the old dest control, and
    # write an empty Status.
    old = dest.control
    new_obj = obj_slot["obj"]
    obj_slot["obj"] = None
    dest.obj = new_obj
    dest.control = CountedBase(use=1, weak=1, table=CONTROL_TABLE)
    if not _is_null_qword(old):
        old.release(True)
    intermediate = Status()
    return _normalize(out, intermediate, config_options, dest,
                      second_translator, options)


def _normalize(out, intermediate, config_options, dest, second_translator,
               options=None):
    """The host's Status normalization branch (0x61ca7ae).

    Code 3 with config_options+1 set: reset to empty. Code 0:
    call the second translator, then move the result out. Any other
    code: move the intermediate Status out unchanged.
    """
    if not isinstance(intermediate, Status):
        raise ValueError("intermediate must be a Status")
    code = _exact(intermediate.code, "status code", 0xFF)
    if code == 3:
        # Config byte +1 is read only on the code-3 arm.
        byte_1 = config_options.get("byte_1", 0)
        if type(byte_1) is bool:
            byte_1 = int(byte_1)
        if _exact(byte_1, "config byte +1", 0xFF):
            out.code, out.subcode, out.state = 0, 0, None
            return out
    if code == 0:
        if not callable(second_translator):
            raise ValueError("second translator must be callable")
        # 0x61ca9b8..0x61ca9c9: rdi=sret, rsi=config_options, rdx=*dest,
        # rcx=0x8(%rsp) (&options_map at 0xb0(%rsp)), not a duplicate *dest.
        result = second_translator(intermediate, config_options, dest.obj,
                                   {} if options is None else options)
        return status_move(out, result)
    return status_move(out, intermediate)


def default_init(registry):
    """The pthread_once initializer 0x61ccfa0.

    Builds an empty string, calls the registry-mutex getter
    0x61f8b60 and the register helper 0x61cbd50 (both by contract),
    which registers the default SliceTransform factory in the
    registry. The helper internals are open; the model records the
    registration as a default entry whose predicate always matches
    and whose factory creates a default object.
    """
    def default_factory(name, obj_slot, detail):
        obj_slot["obj"] = "default-slice-transform"
        return True

    if not isinstance(registry, Registry):
        raise ValueError("registry must be a Registry")
    _validate_buckets(registry.buckets)
    node = None
    for type_name, entries in registry.buckets:
        if type_name == TYPE_NAME:
            node = entries
            break
    if node is None:
        node = []
        registry.buckets.append((TYPE_NAME, node))
    node.append((lambda key: True, default_factory))
    return TYPE_NAME
