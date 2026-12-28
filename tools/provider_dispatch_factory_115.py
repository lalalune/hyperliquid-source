"""Model of node #115's encryption-provider dispatch factory 0x5ffabd0
(slot 21 of the CTREncryptionProvider vtable) and its registry
dispatcher 0x5ffa710.

Bound to work/hl-node-115.bin
(sha256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).

The factory 0x5ffabd0 takes (Status* out, holder, name, block_size). If
the holder's cipher slot (+0x20) is already occupied it returns
kNotSupported "Cannot add keys to CTREncryptionProvider". If the name is
"ROT13" it builds a 0x28-byte ROT13BlockCipher in place (vtable 0x64cfea0,
block_size at +0x20), registers the group "ROT13BlockCipherOptions" with
the block_size map 0x65052c0, wraps the cipher in a 0x18-byte non-inplace
shared_ptr control block (vtable 0x64d0128, counts (1,1)) and stores it
into the holder, releasing the old cipher. Otherwise it copies the name
into a stack string, default-inits a ConfigOptions with 0x60bb890, and
delegates to the registry dispatcher 0x5ffa710, which pthread_once-inits
the provider registry map 0x6505278, configures the provider through the
options-map host 0x609e510, and either resets the cipher slot or
dispatches to the registry factory 0x5ff9fe0. The factory has no direct
E8 caller and no lea site: it is reached only through vtable slot 21.
"""

import numbers

FACTORY = 0x5FFABD0
DISPATCHER = 0x5FFA710
WRAPPER = 0x5FFAE10
TWIN_DISPATCHER = 0x5FFBA10
TWIN_WRAPPER = 0x5FFBDE0
REG_DISPATCH = 0x5FF9FE0
REG_INIT = 0x5FF9C50
CONFIG_INIT = 0x60BB890
STR_CTOR = 0x5FF0300
CONFIGURE_HOST = 0x609E510
NULL_CONFIGURE = 0x609E2D0
REGISTER_OPTIONS = 0x6099CE0

CIPHER_SIZE = 0x28
CONTROL_SIZE = 0x18
VT_ROT13 = 0x64CFEA0
VT_CTRL = 0x64D0128
VT_CTR = 0x64CFFB0
MAP_BLOCK = 0x65052C0
MAP_REGISTRY = 0x6505278

GROUP_NAME = "ROT13BlockCipherOptions"
GATE_MESSAGE = "Cannot add keys to CTREncryptionProvider"
RESET_MESSAGE = "Cannot reset object "

TYPEINFO_CTR = "N7rocksdb21CTREncryptionProviderE"
TYPEINFO_ROT13 = "*N7rocksdb12_GLOBAL__N_116ROT13BlockCipherE"
TYPEINFO_CTRL = (
    "*St15_Sp_counted_ptrIPN7rocksdb12_GLOBAL__N_1"
    "16ROT13BlockCipherELN9__gnu_cxx12_Lock_policyE2EE"
)

# CTREncryptionProvider vtable slots pinned by this packet.
CTR_VTABLE_SLOTS = {
    0: 0x5FF2F00, 1: 0x5FF30B0, 9: 0x609D0E0, 10: 0x60986B0,
    12: 0x609DE80, 13: 0x609D980, 15: 0x5D32A30, 16: 0x5FF1030,
    17: 0x5D2CA00, 18: 0x5D2CA10, 19: 0x5FEFA30, 20: 0x5FF5140,
    21: 0x5FFABD0, 22: 0x5FF3890, 23: 0x5FF02E0, 24: 0x5FEFA40,
    25: 0x5FF49B0,
}
# _Sp_counted_ptr<ROT13BlockCipher> control-block vtable slots.
CTRL_VTABLE_SLOTS = [0x5FEFB60, 0x5FEFD10, 0x5FF0580, 0x5FEFD20, 0x5FEFC60]

MAP_BLOCK_ENTRIES = {
    "block_size": {"type": 22, "verification": 1, "flags": 0x400,
                   "offset": 0},
}

# Status codes (rocksdb::Status::Code).
K_OK = 0
K_NOT_FOUND = 1
K_NOT_SUPPORTED = 3

MASK64 = (1 << 64) - 1


def _qword(value, label):
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % label)
    return value & MASK64


def _byte(value, label):
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % label)
    return value & 0xFF


def _field(obj, name):
    """Read a modelled field, refusing a deleted one cleanly."""
    # A field deleted after construction is a malformed spelling
    # like any other the model checks, not a raw AttributeError.
    try:
        return obj.__dict__[name]
    except (KeyError, AttributeError, TypeError):
        raise ValueError("%s is missing field %r"
                                  % (type(obj).__name__, name))


class Status:
    """A 16-byte Status: code + message."""

    def __init__(self, code=K_OK, message=""):
        self.code = code
        self.message = message

    def is_ok(self):
        # A Status subclass spells the code through a property,
        # and a bool/float code aliases kOk/kNotFound.
        if type(self) is not Status:
            raise ValueError("status code must be an exact integer")
        code = _field(self, "code")
        if type(code) is not int:
            raise ValueError("status code must be an exact integer")
        return (code & 0xFF) == K_OK


class ControlBlock:
    """A shared_ptr control block: use/weak counts."""

    def __init__(self, use_count=1, weak_count=1):
        self.use_count = use_count
        self.weak_count = weak_count
        self.destroyed = False
        self.vtable = None

    def release(self):
        if type(self) is not ControlBlock:
            raise ValueError("control must be an exact ControlBlock")
        raw_use = _field(self, "use_count")
        raw_weak = _field(self, "weak_count")
        if type(raw_use) is not int or type(raw_weak) is not int:
            raise ValueError("control refcounts must be exact integers")
        use = raw_use & 0xFFFFFFFF
        weak = raw_weak & 0xFFFFFFFF
        dispose = getattr(self, "dispose", None)
        if use == 1 and weak == 1:
            # 0x5d350c0 (1,1) fast path: movq $0x0, 0x8(%rdi) zeroes both
            # counts before _M_dispose and _M_destroy.
            self.use_count = 0
            self.weak_count = 0
            try:
                if callable(dispose):
                    dispose()
            finally:
                # A raising dispose must not leave a zero-count
                # block marked undestroyed for a retry to
                # release (and wrap) a second time.
                self.destroyed = True
            return True
        self.use_count = (use - 1) & 0xFFFFFFFF
        self.weak_count = weak
        if use == 1:
            # 0x5d350c0 -> 0x5d35070 slow last-use path: _M_dispose (*0x10)
            # runs first, then 0x5d3508a reloads and decrements weak_count (+0x0c);
            # _M_destroy runs iff post-dispose old weak_count == 1.
            try:
                if callable(dispose):
                    dispose()
            except BaseException:
                # Same cleanup on the slow path: the weak
                # decrement and destroy marking run before the
                # dispose exception propagates.
                self.weak_count = (weak - 1) & 0xFFFFFFFF
                if weak == 1:
                    self.destroyed = True
                raise
            raw_post = _field(self, "weak_count")
            if type(raw_post) is not int:
                raise ValueError("control refcounts must be exact integers")
            post_weak = raw_post & 0xFFFFFFFF
            self.weak_count = (post_weak - 1) & 0xFFFFFFFF
            if post_weak == 1:
                self.destroyed = True
            return True
        return False


def _is_null_pointer(value):
    """True when a shared_ptr qword (ptr at +0x20, control at
    +0x28) reads as null: None, or a plain integer 0 (or a wide
    spelling wrapping to it), exactly as the binary tests it.
    Non-int numeric spellings (bool, float, int subclasses) are refused."""
    if isinstance(value, numbers.Number) and type(value) is not int:
        raise ValueError("pointer slot must not be a non-int number: %r" % (value,))
    return value is None or (type(value) is int
                             and value & MASK64 == 0)


class SharedPtr:
    """A shared_ptr: (ptr, control)."""

    def __init__(self, ptr=None, control=None):
        self.ptr = ptr
        self.control = control

    def is_null(self):
        # A SharedPtr subclass spells the ptr it reports null.
        if type(self) is not SharedPtr:
            raise ValueError("cipher must be an exact SharedPtr")
        return _is_null_pointer(_field(self, "ptr"))


class ROT13BlockCipher:
    """A 0x28-byte ROT13BlockCipher (vtable 0x64cfea0)."""

    SIZE = 0x28

    def __init__(self, block_size):
        self.vtable = VT_ROT13
        self.block_size = _qword(block_size, "block_size")  # +0x20, 8-byte store
        self.groups_registered = []

    def register_group(self, name, options_map):
        _field(self, "groups_registered").append((name, options_map))


class Holder:
    """The holder whose cipher shared_ptr lives at +0x20/+0x28."""

    def __init__(self, cipher=None):
        if not _is_null_pointer(cipher) and type(cipher) is not SharedPtr:
            raise ValueError("cipher must be an exact SharedPtr")
        self.cipher = SharedPtr() if _is_null_pointer(cipher) else cipher

    def store_cipher(self, new):
        # Exact holder/cipher shapes, validated before the swap:
        # a subclass spells the slot, a non-SharedPtr crashes on
        # the control read, and a string/nonzero-int control
        # crashed raw on release instead of refusing.
        if type(self) is not Holder or type(new) is not SharedPtr:
            raise ValueError("holder/cipher must be exact shapes")
        old = _field(self, "cipher")
        if type(old) is not SharedPtr:
            raise ValueError("cipher must be an exact SharedPtr")
        control = _field(old, "control")
        if not _is_null_pointer(control) \
                and type(control) is not ControlBlock:
            raise ValueError("control must be an exact ControlBlock")
        self.cipher = new
        if not _is_null_pointer(control):
            control.release()
        return old


def dispatch(name, block_size, holder):
    """The 0x5ffabd0 dispatch factory.

    Returns (status, outcome) where outcome is "gate-error", "rot13" or
    "delegate". On the ROT13 path the holder receives the new cipher and
    the outcome carries the cipher and its control block.
    """
    if type(holder) is not Holder:
        raise ValueError("holder must be an exact Holder")
    cipher = _field(holder, "cipher")
    if type(cipher) is not SharedPtr:
        raise ValueError("holder must be an exact Holder")
    if not cipher.is_null():
        return (Status(K_NOT_SUPPORTED, GATE_MESSAGE), "gate-error")
    # The name is read only past the gate: a str subclass spells
    # "ROT13" through __eq__, and bytes/list never equal it.
    if type(name) is not str:
        raise ValueError("name must be an exact string")
    block_size = _qword(block_size, "block_size")
    # 0x5ffac83: call strcmp@plt against "ROT13" stops at the first NUL byte.
    cstr = name.split("\x00", 1)[0]
    if cstr == "ROT13":
        cipher = ROT13BlockCipher(block_size)
        cipher.register_group(GROUP_NAME, MAP_BLOCK)
        control = ControlBlock(use_count=1, weak_count=1)
        control.vtable = VT_CTRL
        wrapped = SharedPtr(cipher, control)
        holder.store_cipher(wrapped)
        return (Status(K_OK), ("rot13", cipher, control))
    # 0x5ffad7c: call 0x5ff0300 copies the name through strlen@plt, so the
    # dispatcher receives only the bytes before the first NUL.
    return (Status(K_OK), ("delegate", cstr, block_size))


class ConfigOptions:
    """ConfigOptions as default-initialized by 0x60bb890."""

    def __init__(self):
        self.flags_word = 0x01010100  # +0x00
        self.plus_0x10 = 1
        self.delimiter = ";"  # +0x18 (0x3b)
        self.plus_0x28 = 0
        self.plus_0x2c = 0xFF
        self.plus_0x30 = 0x80000
        self.byte_0x01 = 0x01  # second byte of the flags word

    def byte_01(self):
        return _field(self, "byte_0x01")


def string_from_cstr(text):
    """The 0x5ff0300 string ctor: SSO for <= 15 bytes, heap above."""
    # A str subclass spells its length, and bytes/list measure
    # elements that are not the cstr's characters.
    if type(text) is not str:
        raise ValueError("text must be an exact string")
    # 0x5ff0333: call strlen@plt stops at the first NUL byte and counts
    # bytes; 0x5ff033f: cmp $0xf, %rax selects heap above 15 bytes.
    cstr = text.split("\x00", 1)[0]
    return {"text": cstr, "heap": len(cstr.encode("utf-8")) > 15}


def registry_dispatcher(name, opts, holder, configure):
    """The 0x5ffa710 registry dispatcher, driven by a configure outcome.

    `configure` is a dict with keys: status (Status from 0x609e510),
    out_name (str, "" when empty) and map_nonempty (bool). Returns
    (status, outcome) where outcome is one of "configure-error",
    "factory-dispatch", "reset-error", "reset-ok".
    """
    # configure is the documented plain dict: a subclass spells
    # status/out_name/map_nonempty, a list/string crashes raw,
    # and truthiness let "false"/[0] spell the map state. Each
    # field is required only on the arm that reads it.
    if type(configure) is not dict or not any(
            type(k) is str and k == "status" for k in configure):
        raise ValueError("configure must be an exact dict with status")
    status = configure["status"]
    if type(status) is not Status:
        raise ValueError("status must be an exact Status")
    if not status.is_ok():
        return (status, "configure-error")
    if not any(type(k) is str and k == "out_name" for k in configure):
        raise ValueError("configure is missing out_name")
    if type(configure["out_name"]) is not str:
        raise ValueError("out_name must be an exact string")
    if configure["out_name"]:
        return (Status(K_OK), ("factory-dispatch", configure["out_name"]))
    if not any(type(k) is str and k == "map_nonempty" for k in configure):
        raise ValueError("configure is missing map_nonempty")
    if type(configure["map_nonempty"]) is not bool:
        raise ValueError("map_nonempty must be an exact bool")
    if configure["map_nonempty"]:
        return (Status(K_NOT_SUPPORTED, RESET_MESSAGE), "reset-error")
    # Resetting the shared_ptr slot releases the old cipher's
    # control block, exactly as storing a replacement does.
    holder.store_cipher(SharedPtr())
    return (Status(K_OK), "reset-ok")


def dispatcher_factory_tail(code, opts_byte_01):
    """The 0x5ffa710 factory-dispatch tail after 0x5ff9fe0 returns.

    Returns "swallow-to-ok" when a code-3 result is swallowed to kOk,
    "null-configure" when a code-0 result falls through to 0x609e2d0,
    and "propagate" otherwise.
    """
    opts_byte_01 = _byte(opts_byte_01, "opts_byte_01")
    # The Status code is a byte field, like opts_byte_01: read it at
    # native width (exact int only, so bool/float/subclass spellings
    # of 0/3 do not alias the kOk/kNotSupported branches).
    code = _byte(code, "code")
    if opts_byte_01 != 0 and code == 3:
        return "swallow-to-ok"
    # 0x5ffa996..0x5ffa9a2: opts_byte_01 != 0 with code != 3 falls through
    # to 0x5ffa9a0 (test %al, %al; je 0x5ffaa38 -> null-configure 0x609e2d0).
    if code == 0:
        return "null-configure"
    return "propagate"


def wrapper_id_guard(rcx_count, rcx_name_starts_with_id, r8_plus_0x08):
    """The 0x5ffae10 'id'-guard wrapper.

    Returns "clear" when rcx+0x08 == 2, the rcx name starts with "id"
    (0x6469) and r8+0x08 == 0; otherwise "forward" to the dispatcher.
    """
    if _qword(rcx_count, "rcx_count") != 2:
        return "forward"
    # Read only on this arm: "false"/[0]/2 spelled the id prefix
    # through truthiness.
    if type(rcx_name_starts_with_id) is not bool:
        raise ValueError("rcx_name_starts_with_id must be an exact bool")
    if not rcx_name_starts_with_id:
        return "forward"
    if _qword(r8_plus_0x08, "r8_plus_0x08") == 0:
        return "clear"
    return "forward"
