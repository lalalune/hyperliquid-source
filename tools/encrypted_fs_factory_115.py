"""Model of node #115's EncryptedFileSystemImpl factory 0x5ff6690 and the
FileSystemWrapper ctor 0x5fe7210.

Bound to work/hl-node-115.bin
(sha256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).

The factory 0x5ff6690 builds a 0x40-byte
rocksdb::(anonymous namespace)::EncryptedFileSystemImpl (vtable 0x64cfca0):
the FileSystemWrapper ctor 0x5fe7210 stores the caller-supplied wrapped
FileSystem shared_ptr at +0x20/+0x28 and registers the empty-named group
with the static map 0x65051e0 (one entry, "target", type 22, verification
1, flags 0x2400, offset 0); the factory itself stores the caller-supplied
BlockCipher shared_ptr at +0x30/+0x38 and registers the group
"EncryptionProvider" with the static map 0x6505300 (one entry,
"provider", type 22, verification 1, flags 0x400, offset 0). Replacing
the provider in the out slot destroys the old object through its vtable
slot 1. The factory is reached only from the registered factory
0x5fe7a20, which passes two empty shared_ptrs, so the registered
"EncryptedFileSystem" starts blank and is configured later through the
"target" and "provider" options. The factories are registered by
RegisterBuiltinFileSystems 0x5febf50 alongside TimedFS,
ReadOnlyFilesystem, CountedFileSystem and MemoryFileSystem.
"""

from types import MappingProxyType

FACTORY = 0x5FF6690
WRAPPER_CTOR = 0x5FE7210
FS_CTOR = 0x5FE7080
GROUP_DTOR = 0x5FE70B0
DTOR = 0x5FF3000
DEL_DTOR = 0x5FF3050
REG_FACTORY = 0x5FE7A20
NAME_FN = 0x5FEF930
RECORD_CTOR = 0x5FE7EE0
STATIC_INIT = 0x5FEB760
BUILDER = 0x5FEBF50
MANAGER = 0x5FE5700

OBJECT_SIZE = 0x40
VTABLE_IMPL = 0x64CFCA0
VTABLE_WRAPPER = 0x64CF200
VTABLE_FS = 0x64CF008
VTABLE_CONFIG = 0x64D3430

GROUP_NAME = "EncryptionProvider"
GROUP_MAP = 0x6505300
TARGET_MAP = 0x65051E0

# The pinned static-map / registry contents: frozen at every level so
# an in-place rewrite cannot change what the factory registers.
MAP_ENTRIES = MappingProxyType({
    0x6505300: MappingProxyType({
        "provider": MappingProxyType(
            {"type": 22, "verification": 1, "flags": 0x400,
             "offset": 0}),
    }),
    0x65051E0: MappingProxyType({
        "target": MappingProxyType(
            {"type": 22, "verification": 1, "flags": 0x2400,
             "offset": 0}),
    }),
})

REGISTRY = MappingProxyType({
    "TimedFS": MappingProxyType(
        {"factory": 0x5FE74A0, "manager": 0x5FE56A0}),
    "ReadOnlyFilesystem": MappingProxyType(
        {"factory": 0x5FE7720, "manager": 0x5FE56D0}),
    "EncryptedFileSystem": MappingProxyType(
        {"factory": 0x5FE7A20, "manager": 0x5FE5700}),
    "CountedFileSystem": MappingProxyType(
        {"factory": 0x5FE75E0, "manager": 0x5FE5730}),
    "MemoryFileSystem": MappingProxyType(
        {"factory": 0x5FE58B0, "manager": 0x5FE5760}),
})

MANAGER_TYPEINFO = 0x64CEDA8  # the RegisterBuiltinFileSystems lambda

# GOT callback pair shared by the option records (#4379).
CALLBACKS = (0x5FD5460, 0x5FD7470)

def _exact(value, name, mask=0xFFFFFFFFFFFFFFFF):
    # A native field read exactly: bool/float spellings never alias,
    # wide values wrap to the field width.
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value & mask


class ControlBlock:
    """A shared_ptr control block: use/weak counts."""

    def __init__(self, use_count=1, weak_count=1):
        # Construction is a field write: both dword counts are
        # exact-read here, not only on first bump/release.
        self.use_count = _exact(use_count, "use count", 0xFFFFFFFF)
        self.weak_count = _exact(weak_count, "weak count", 0xFFFFFFFF)
        self.destroyed = False

    def _check_live(self):
        if type(self) is not ControlBlock:
            raise ValueError("control block must be exact")
        if type(self.destroyed) is not bool or self.destroyed:
            raise ValueError("control block is already destroyed")
        use = _exact(self.use_count, "use count", 0xFFFFFFFF)
        weak = _exact(self.weak_count, "weak count", 0xFFFFFFFF)
        return use, weak

    def bump_use(self):
        # Plain addl when __libc_single_threaded, else lock addl;
        # the outcome is the same either way. The count is a dword:
        # validate before bumping. A destroyed block cannot be
        # resurrected by a later copy.
        use, weak = self._check_live()
        self.weak_count = weak
        self.use_count = (use + 1) & 0xFFFFFFFF

    def release(self):
        use, weak = self._check_live()
        if use == 0:
            # Releasing a zero count would wrap the dword to
            # 0xffffffff instead of destroying the object.
            raise ValueError("release of a zero use count")
        self.weak_count = weak
        self.use_count = use - 1
        if self.use_count == 0:
            self.destroyed = True
            return True
        return False


def _check_shared(ptr, control, name="shared_ptr"):
    # One shared_ptr is either empty (both words null) or a string
    # token naming the object plus its exact control block. A lone
    # token or lone control block is not a state the factory stores,
    # and a duck-typed control must not receive the count bump.
    if ptr is None and control is None:
        return
    if type(ptr) is not str or type(control) is not ControlBlock:
        raise ValueError("%s must be empty or (token, ControlBlock)"
                         % name)
    control._check_live()


def _check_shared_arg(value, name):
    # The factory arguments may also be None (an empty shared_ptr
    # passed by value); anything else must be an exact SharedPtr.
    if value is None:
        return
    if type(value) is not SharedPtr:
        raise ValueError("%s must be an exact SharedPtr or None" % name)
    _check_shared(value.ptr, value.control, name)


class SharedPtr:
    """A shared_ptr: (ptr, control)."""

    def __init__(self, ptr=None, control=None):
        _check_shared(ptr, control)
        self.ptr = ptr
        self.control = control

    def _check(self):
        if type(self) is not SharedPtr:
            raise ValueError("shared_ptr must be exact")
        _check_shared(self.ptr, self.control)

    def is_null(self):
        self._check()
        return self.ptr is None

    def copy(self):
        self._check()
        if self.control is not None:
            self.control.bump_use()
        return SharedPtr(self.ptr, self.control)

    def release(self):
        self._check()
        if self.control is None:
            return False
        destroyed = self.control.release()
        # Like a reset, the released words are cleared, so releasing
        # the same shared_ptr again cannot decrement twice.
        self.ptr = None
        self.control = None
        return destroyed


class OptionRecord:
    """One OptionTypeInfo record, as built by the record ctor 0x5fe7ee0."""

    def __init__(self, offset, verification, flags):
        # The ctor hardcodes type 22 and ORs 0x400 into the flags.
        # offset/verification/flags are dwords (esi/edx/ecx).
        self.offset = _exact(offset, "offset", 0xFFFFFFFF)
        self.type = 22
        self.verification = _exact(verification, "verification",
                                   0xFFFFFFFF)
        self.flags = _exact(flags, "flags", 0xFFFFFFFF) | 0x400
        self.callbacks = CALLBACKS

    def pack(self):
        # Re-read every dword field, so post-construction mutation
        # to a bool/float spelling refuses here too. The ctor pins
        # type 22, the 0x400 flag bit and the callback pair, so a
        # record mutated away from those is not one it built.
        if type(self) is not OptionRecord:
            raise ValueError("option record must be exact")
        _exact(self.offset, "offset", 0xFFFFFFFF)
        flags = _exact(self.flags, "flags", 0xFFFFFFFF)
        if _exact(self.type, "type", 0xFFFFFFFF) != 22 \
                or not flags & 0x400 or self.callbacks != CALLBACKS:
            raise ValueError("option record fields were rewritten")
        return ((_exact(self.verification, "verification", 0xFFFFFFFF)
                 << 32)
                | 22)


def build_target_record():
    """The 'target' record built by the static init 0x5feb760."""
    return OptionRecord(offset=0, verification=1, flags=0x2000)


def build_provider_record():
    """The 'provider' record built by the static init 0x5ff7c90."""
    return OptionRecord(offset=0, verification=1, flags=0x0000)


class FileSystemWrapper:
    """The FileSystemWrapper subobject built by 0x5fe7210."""

    def __init__(self, wrapped):
        _check_shared_arg(wrapped, "wrapped")
        self.vtable = VTABLE_WRAPPER
        self.size = OBJECT_SIZE
        # FileSystem ctor 0x5fe7080: vtable 0x64cf008, group vector zeroed.
        self.fs_vtable = VTABLE_FS
        self.groups = []
        # Wrapper ctor: copy the wrapped shared_ptr to +0x20/+0x28.
        self.wrapped_fs = wrapped.copy() if wrapped is not None else SharedPtr()
        # Register the empty-named group with the target map.
        self.groups.append(("", TARGET_MAP))

    def name(self):
        # Slot 14 is pure virtual in the wrapper.
        return None


class EncryptedFileSystemImpl(FileSystemWrapper):
    """The 0x40-byte object built by the factory 0x5ff6690."""

    def __init__(self, wrapped, cipher):
        # Validate the cipher before the wrapper ctor bumps the
        # wrapped use count, so a malformed cipher leaks no bump.
        _check_shared_arg(cipher, "cipher")
        super().__init__(wrapped)
        self.vtable = VTABLE_IMPL
        # The factory zeroes +0x38, then copies the cipher shared_ptr
        # to +0x30/+0x38 with a use-count bump.
        self.cipher = cipher.copy() if cipher is not None else SharedPtr()
        self.groups.append((GROUP_NAME, GROUP_MAP))
        self.destroyed = False
        self.destroy_log = []

    def name(self):
        # Slot 14 override 0x5fef930 returns the literal 0x44470e.
        return "EncryptedFileSystem"

    def destroy(self):
        """The complete dtor 0x5ff3000: release order is cipher first."""
        # The dtor runs once. Validate the whole object before any
        # release or log entry, so a second destroy (or a member
        # mutated into a malformed shape) cannot decrement the
        # cipher/wrapped counts a second time.
        if type(self) is not EncryptedFileSystemImpl:
            raise ValueError("object must be exact")
        if type(self.destroyed) is not bool or self.destroyed:
            raise ValueError("object is already destroyed")
        if type(self.destroy_log) is not list or self.destroy_log:
            raise ValueError("destroy log must start empty")
        if self.groups != [("", TARGET_MAP),
                            (GROUP_NAME, GROUP_MAP)]:
            raise ValueError("registered groups were rewritten")
        _check_shared_arg(self.cipher, "cipher")
        _check_shared_arg(self.wrapped_fs, "wrapped")
        if self.cipher is None or self.wrapped_fs is None:
            raise ValueError("stored shared_ptrs must not be None")
        self.destroy_log.append("reset vtable to impl")
        if not self.cipher.is_null():
            self.destroy_log.append("release cipher")
            self.cipher.release()
        self.destroy_log.append("reset vtable to wrapper")
        if not self.wrapped_fs.is_null():
            self.destroy_log.append("release wrapped fs")
            self.wrapped_fs.release()
        self.destroy_log.append("group dtor")
        self.groups = []
        self.destroyed = True

    def deleting_destroy(self):
        """The deleting dtor 0x5ff3050: destroy, then sized delete."""
        self.destroy()
        self.destroy_log.append(f"sized delete {OBJECT_SIZE:#x}")
        return OBJECT_SIZE


def _check_out_current(value):
    # The slot holds the factory's object or nothing; a live object
    # only -- an already-destroyed one cannot be destroyed again by
    # the next store.
    if value is None:
        return
    if type(value) is not EncryptedFileSystemImpl:
        raise ValueError("out slot must hold an exact impl or None")
    if type(value.destroyed) is not bool or value.destroyed:
        raise ValueError("out slot holds a destroyed object")


class OutSlot:
    """The out slot the factory stores into (a T* variable)."""

    def __init__(self, current=None):
        _check_out_current(current)
        self.current = current

    def store(self, new):
        """Store the new object, destroying the old via vtable slot 1."""
        if type(self) is not OutSlot:
            raise ValueError("out slot must be exact")
        _check_out_current(self.current)
        _check_out_current(new)
        old = self.current
        if new is not None and new is old:
            # Storing the held object over itself would destroy the
            # very object the slot still points at.
            raise ValueError("out slot already holds this object")
        self.current = new
        if old is not None:
            old.deleting_destroy()
        return old


def create_encrypted_fs(wrapped, cipher, out_slot):
    """Mirror of the factory 0x5ff6690.

    Returns (status_code, object): status 0 is kOk. The factory always
    returns kOk; the out slot holds the new object.
    """
    # Validate every argument before constructing, so a malformed
    # out slot cannot leak the wrapped/cipher use-count bumps.
    _check_shared_arg(wrapped, "wrapped")
    _check_shared_arg(cipher, "cipher")
    if type(out_slot) is not OutSlot:
        raise ValueError("out slot must be exact")
    _check_out_current(out_slot.current)
    obj = EncryptedFileSystemImpl(wrapped, cipher)
    out_slot.store(obj)
    return 0, obj


def create_registered_encrypted_fs(out_slot, error_string, fail=False):
    """Mirror of the registered factory 0x5fe7a20.

    Passes two empty shared_ptrs to the factory. On success returns the
    object and leaves the error string untouched; on failure formats the
    Status into the error string (via 0x61cfed0) and returns the
    out-slot contents (None here).
    """
    if type(fail) is not bool:
        raise ValueError("fail must be an exact bool")
    if fail:
        # Only the failure arm writes the error string: an exact
        # one-element list, not a dict keyed by 0 or a longer list.
        # On success it stays unread, as the docstring states.
        if type(error_string) is not list or len(error_string) != 1 \
                or type(error_string[0]) is not str:
            raise ValueError("error string must be a one-element list")
        error_string[0] = "Status(error)"
        return None
    _, obj = create_encrypted_fs(SharedPtr(), SharedPtr(), out_slot)
    return obj


def manager_op(op, rdi_holder, rsi=None):
    """Mirror of the std::function manager 0x5fe5700.

    op 0 stores the lambda typeinfo, op 1 stores rsi, anything else
    returns 0 without storing. Always returns 0.
    """
    # The manager op is a dword: bool/float spellings of 0/1 must
    # not select a storing arm.
    op = _exact(op, "manager op", 0xFFFFFFFF)
    if op in (0, 1):
        # The storing arms write through the holder pointer: an
        # exact one-element list, not a dict keyed by 0. The other
        # arms never touch the holder, so it stays unread there.
        if type(rdi_holder) is not list or len(rdi_holder) != 1:
            raise ValueError("holder must be a one-element list")
    if op == 0:
        rdi_holder[0] = MANAGER_TYPEINFO
    elif op == 1:
        # rsi is the qword being stored: exact-read before storing.
        rdi_holder[0] = _exact(rsi, "stored pointer")
    return 0
