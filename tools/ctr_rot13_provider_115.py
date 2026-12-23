"""Model of node #115's CTR/ROT13 provider factories 0x5ff6a00 / 0x5ff6d60
and the CTREncryptionProvider holder init 0x5ff6880.

Bound to work/hl-node-115.bin
(sha256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).

The two factories are registry entries built by 0x5ff88c0: "1://test"
-> 0x5ff6a00 and "CTR" -> 0x5ff6d60. Both build the same two objects:

  * a 0x38-byte _Sp_counted_ptr_inplace<ROT13BlockCipher> (vtable
    0x64d0160): use_count 1 / weak_count 1 from the (1, 1) qword at
    0x459b20, with the ROT13BlockCipher in place at +0x10 (vtable
    0x64cfea0, block_size 32 at +0x30);
  * a 0x30-byte CTREncryptionProvider (vtable 0x64cffb0) holding an
    aliasing shared_ptr<BlockCipher> at +0x20/+0x28: ptr points at the
    in-place cipher, control is the in-place control block itself.

The factory registers the group "ROT13BlockCipherOptions" with the static
map 0x65052c0 (one entry, "block_size", type 22, verification 1, flags
0x400, offset 0) and the provider init 0x5ff6880 registers the group
"Cipher" with the static map 0x6505280 (one entry, "cipher", same pack
and flags). The "CTR" factory 0x5ff6d60 builds the ROT13 provider only
when the spec ends with "://test" (ends_with via 0x61d1390); otherwise
it builds an empty Cipher holder whose cipher is null.

Replacing the provider in the out slot destroys the old one: vtable
slot 1 of the old provider is compared against the CTREncryptionProvider
deleting destructor 0x5ff30b0 (held in GOT slot 0x64ed998). If it differs,
the derived deleting destructor runs instead; if it is the base one, the
destruction is inlined: vtable reset to 0x64cffb0, cipher shared_ptr
released, vtable reset to 0x64d3430 (rocksdb::Configurable), the
option-groups vector destroyed element by element, then the object
freed (sized delete, 0x30 bytes).
"""

DEFAULT_BLOCK_SIZE = 32
TEST_SUFFIX = "://test"

ROT13_GROUP_NAME = "ROT13BlockCipherOptions"
ROT13_GROUP_MAP = 0x65052C0
CIPHER_GROUP_NAME = "Cipher"
CIPHER_GROUP_MAP = 0x6505280

WRAPPER_SIZE = 0x38
PROVIDER_SIZE = 0x30
VTABLE_INPLACE = 0x64D0160
VTABLE_CTR = 0x64CFFB0
VTABLE_CONFIG = 0x64D3430
VTABLE_ROT13 = 0x64CFEA0
DTOR_CTR = 0x5FF30B0

MAP_ENTRIES = {
    0x65052C0: {
        "block_size": {"type": 22, "verification": 1, "flags": 0x400,
                       "offset": 0},
    },
    0x6505280: {
        "cipher": {"type": 22, "verification": 1, "flags": 0x400,
                   "offset": 0},
    },
}

REGISTRY = {
    "1://test": {"factory": 0x5FF6A00, "paired": 0x5FEFA80},
    "CTR": {"factory": 0x5FF6D60, "paired": 0x5FEFA50},
    "ROT13": {"factory": 0x5FF7120, "paired": 0x5FEFAB0},
}

def _pinned(name, expected):
    # DEFAULT_BLOCK_SIZE is the ROT13 block size 32,
    # TEST_SUFFIX the ://test gate the CTR factory
    # 0x5ff6d60 builds the ROT13 provider on,
    # ROT13_GROUP_NAME/MAP and CIPHER_GROUP_NAME/
    # MAP the registered option groups and their
    # static maps, WRAPPER_SIZE/PROVIDER_SIZE the
    # 0x38 in-place wrapper and 0x30 provider,
    # VTABLE_* the in-place/CTR/Configurable/
    # ROT13 vptrs, DTOR_CTR the base deleting
    # destructor the inline destroy compares
    # against, MAP_ENTRIES the option entries and
    # REGISTRY the factory registry spellings:
    # rebound or mutated in place, the gate built
    # the ROT13 provider for a plain spec (or the
    # empty holder for a test spec), another
    # vptr/size/destructor was spelled, or a
    # derived destructor ran as the base one.
    # (MAP_ENTRIES/REGISTRY are plain mutable
    # dicts; the names were not checked either.)
    if type(globals().get(name)) is not type(expected) or \
            globals().get(name) != expected:
        raise ValueError("%s constant is not the pinned value" % name)

def _pinned_constants():
    _pinned('DEFAULT_BLOCK_SIZE', 32)
    _pinned('TEST_SUFFIX', '://test')
    _pinned('ROT13_GROUP_NAME', 'ROT13BlockCipherOptions')
    _pinned('ROT13_GROUP_MAP', 0x65052C0)
    _pinned('CIPHER_GROUP_NAME', 'Cipher')
    _pinned('CIPHER_GROUP_MAP', 0x6505280)
    _pinned('WRAPPER_SIZE', 0x38)
    _pinned('PROVIDER_SIZE', 0x30)
    _pinned('VTABLE_INPLACE', 0x64D0160)
    _pinned('VTABLE_CTR', 0x64CFFB0)
    _pinned('VTABLE_CONFIG', 0x64D3430)
    _pinned('VTABLE_ROT13', 0x64CFEA0)
    _pinned('DTOR_CTR', 0x5FF30B0)
    _pinned('MAP_ENTRIES', {105927360: {'block_size': {'type': 22,
                            'verification': 1,
                            'flags': 1024,
                            'offset': 0}},
 105927296: {'cipher': {'type': 22,
                        'verification': 1,
                        'flags': 1024,
                        'offset': 0}}})
    _pinned('REGISTRY', {'1://test': {'factory': 100624896, 'paired': 100596352},
 'CTR': {'factory': 100625760, 'paired': 100596304},
 'ROT13': {'factory': 100626720, 'paired': 100596400}})



def _exact(value, name, mask=0xFFFFFFFFFFFFFFFF):
    # A native field read exactly: bool/float spellings never alias,
    # wide values wrap to the field width.
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value & mask


class SharedPtr:
    """A shared_ptr: (ptr, control). The control carries use/weak counts."""

    def __init__(self, ptr, control):
        self.ptr = ptr
        self.control = control

    def is_null(self):
        return self.ptr is None and self.control is None

    def copy(self):
        if self.control is not None:
            # Both counts are dwords in the same control block:
            # validate both before bumping either.
            use = _exact(self.control.use_count, "use count", 0xFFFFFFFF)
            weak = _exact(self.control.weak_count, "weak count",
                          0xFFFFFFFF)
            self.control.weak_count = weak
            self.control.use_count = (use + 1) & 0xFFFFFFFF
        return SharedPtr(self.ptr, self.control)

    def release(self):
        """Release one reference (0x5d350c0 / 0x5d35070); returns True when the
        control block itself is destroyed."""
        if self.control is None:
            return False
        use = _exact(self.control.use_count, "use count", 0xFFFFFFFF)
        weak = _exact(self.control.weak_count, "weak count", 0xFFFFFFFF)
        # Fast path at 0x5d350c4..0x5d35137: (use_count, weak_count) == (1, 1)
        # stores qword 0 at +0x08 (zeroing both counts), calls _M_dispose()
        # (*0x10(%rax)), then tail-jumps _M_destroy() (*0x18(%rax)).
        if use == 1 and weak == 1:
            self.control.use_count = 0
            self.control.weak_count = 0
            if hasattr(self.control, "dispose"):
                self.control.dispose()
            self.control.destroy()
            return True
        # Slow path at 0x5d350e3..0x5d35140: decrement 32-bit use_count; only
        # when pre-decrement use_count == 1 jump to 0x5d35070, which calls
        # _M_dispose(), decrements 32-bit weak_count at +0x0c, and calls
        # _M_destroy() only when pre-decrement weak_count == 1.
        self.control.weak_count = weak
        self.control.use_count = (use - 1) & 0xFFFFFFFF
        if use == 1:
            if hasattr(self.control, "dispose"):
                self.control.dispose()
            # 0x5d35070 loads/decrements weak_count at 0xc(%rbx) AFTER _M_dispose().
            post_weak = _exact(self.control.weak_count, "weak count",
                               0xFFFFFFFF)
            self.control.weak_count = (post_weak - 1) & 0xFFFFFFFF
            if post_weak == 1:
                self.control.destroy()
                return True
        return False


class InplaceRot13Control:
    """The 0x38-byte _Sp_counted_ptr_inplace<ROT13BlockCipher>."""

    def __init__(self, block_size=DEFAULT_BLOCK_SIZE):
        self.vtable = VTABLE_INPLACE
        self.size = WRAPPER_SIZE
        self.use_count = 1
        self.weak_count = 1
        self.cipher = {
            "vtable": VTABLE_ROT13,
            "block_size": _exact(block_size, "block size"),
        }
        self.destroyed = False

    def dispose(self):
        self.cipher = None

    def destroy(self):
        self.destroyed = True
        self.cipher = None


class CTREncryptionProvider:
    """The 0x30-byte object built by 0x5ff6880."""

    def __init__(self, cipher_ptr):
        self.vtable = VTABLE_CTR
        self.size = PROVIDER_SIZE
        # Configurable group-vector triple, empty: begin/end/capacity.
        self.groups = []
        # The Cipher option group, registered by 0x5ff6880.
        self.groups.append({
            "name": CIPHER_GROUP_NAME,
            "base_offset": 0x20,
            "map": CIPHER_GROUP_MAP,
            "entries": {k: dict(v) for k, v in MAP_ENTRIES[CIPHER_GROUP_MAP].items()},
        })
        self.cipher = cipher_ptr
        # Deleting destructor (vtable slot 1); the base one is 0x5ff30b0.
        self.deleting_dtor = DTOR_CTR
        self.destroyed = False
        self.destroy_trace = []


def build_rot13_wrapper(block_size=DEFAULT_BLOCK_SIZE):
    """Mirror the wrapper construction shared by both factories."""
    _pinned_constants()
    wrapper = InplaceRot13Control(block_size)
    # The factory registers ROT13BlockCipherOptions on the in-place cipher.
    group = {
        "name": ROT13_GROUP_NAME,
        "base_offset": 0x30,
        "map": ROT13_GROUP_MAP,
        "entries": {k: dict(v) for k, v in MAP_ENTRIES[ROT13_GROUP_MAP].items()},
    }
    return wrapper, group


def init_provider(cipher_ptr):
    """Mirror 0x5ff6880: build the 0x30-byte provider around a shared_ptr."""
    _pinned_constants()
    return CTREncryptionProvider(cipher_ptr)


def destroy_provider(provider):
    """Mirror the old-provider destruction in 0x5ff6a00 / 0x5ff6d60.

    Returns the ordered list of steps taken. A derived deleting
    destructor (anything other than 0x5ff30b0) is called instead of the
    inline steps.
    """
    _pinned_constants()
    trace = []
    if provider is None:
        return trace
    # Exact provider, destroyed once: a duck-typed object could
    # spell the dtor/cipher/groups the destruction reads, and a
    # second destroy released the cipher shared_ptr again and
    # freed the object a second time.
    if type(provider) is not CTREncryptionProvider:
        raise ValueError("provider must be an exact CTREncryptionProvider")
    if type(provider.destroyed) is not bool or provider.destroyed:
        raise ValueError("provider is already destroyed")
    # The deleting-dtor slot is a qword: a float spelling of
    # 0x5ff30b0 must not alias the base destructor.
    # Read into a local: deciding must not rewrite the slot.
    deleting_dtor = _exact(provider.deleting_dtor,
                           "deleting destructor")
    if deleting_dtor != DTOR_CTR:
        trace.append(("call_derived_dtor", deleting_dtor))
        provider.destroyed = True
        provider.destroy_trace = trace
        return trace
    # Validate everything the inline steps read before the
    # cipher release lands: a group without a name otherwise
    # crashed with KeyError after the shared_ptr was already
    # released, leaving a half-destroyed provider.
    if provider.cipher is not None and \
            type(provider.cipher) is not SharedPtr:
        raise ValueError("cipher must be an exact SharedPtr")
    if type(provider.groups) is not list or any(
            type(group) is not dict
            or type(group.get("name")) is not str
            for group in provider.groups):
        raise ValueError("groups must be exact named group dicts")
    provider.vtable = VTABLE_CTR
    trace.append(("vtable_reset", VTABLE_CTR))
    # 0x5ff6b62..0x5ff6b74 / 0x5ff6eac..0x5ff6ebe / 0x5ff6fb9..0x5ff6fcb /
    # 0x5ff30c9..0x5ff30d2: load +0x28 control and skip 0x5d350c0 when null.
    if provider.cipher is not None and provider.cipher.control is not None:
        provider.cipher.release()
        trace.append(("release_cipher_shared_ptr", True))
    provider.vtable = VTABLE_CONFIG
    trace.append(("vtable_reset", VTABLE_CONFIG))
    for group in provider.groups:
        trace.append(("destroy_group", group["name"]))
    provider.groups = []
    trace.append(("free_object", PROVIDER_SIZE))
    provider.destroyed = True
    provider.destroy_trace = trace
    return trace


def _replace(out_slot, provider):
    """Mirror the out-slot swap: store the new provider, destroy the old,
    and reload *out_slot afterwards (0x5ff6be9: mov 0x0(%rbp),%rbx)."""
    if type(out_slot) is not list or not out_slot:
        raise ValueError("out_slot must be a non-empty exact list")
    old = out_slot[0]
    out_slot[0] = provider
    if old is not None:
        destroy_provider(old)
    return out_slot[0]


def create_provider_1_test(out_slot):
    """Mirror factory 0x5ff6a00 (registry name "1://test").

    Unconditionally builds the ROT13 provider: the in-place wrapper,
    the ROT13BlockCipherOptions registration, the aliasing shared_ptr
    handoff to 0x5ff6880, and the out-slot swap. The factory's own
    wrapper reference is released after the handoff.
    """
    _pinned_constants()
    wrapper, group = build_rot13_wrapper()
    mine = SharedPtr(wrapper.cipher, wrapper)
    provider = init_provider(mine.copy())
    provider.rot13_group = group
    provider.wrapper = wrapper
    # 0x5ff6b35..0x5ff6bf7 (0x5ff6a00) and 0x5ff6e7f..0x5ff6f3f (0x5ff6d60):
    # swap out_slot and destroy the old provider BEFORE calling 0x5d350c0 on
    # the factory's own shared_ptr (and release on unwind at 0x5ff6c4c/0x5ff706b).
    try:
        return _replace(out_slot, provider)
    finally:
        mine.release()


def ends_with_test(spec):
    """Mirror the 0x5ff6d60 gate: ends_with(spec, "://test")."""
    # The spec is a plain byte string in the binary: a str
    # subclass overriding endswith spells the gate answer itself
    # (True for "CTR", False for "x://test"), building the ROT13
    # provider for a spec that never carried the suffix, or the
    # empty holder for one that did.
    _pinned_constants()
    if type(spec) is not str:
        raise ValueError("spec must be exact text")
    return spec.endswith(TEST_SUFFIX)


def create_provider_ctr(spec, out_slot):
    """Mirror factory 0x5ff6d60 (registry name "CTR").

    Spec ending with "://test" -> the ROT13 provider, exactly as
    0x5ff6a00 builds it. Any other spec -> an empty Cipher holder whose
    cipher shared_ptr is null; the provider is still stored and the old
    provider destroyed the same way.
    """
    if ends_with_test(spec):
        return create_provider_1_test(out_slot)
    provider = init_provider(SharedPtr(None, None))
    return _replace(out_slot, provider)
