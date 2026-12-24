"""Model of the node #115 hash delegate at 0x61c3230.

The parent hash callee at 0x61c3530 (packet
RE-001-hash-callee-61c3530-115, PR #3486) handles input lengths
0..128 itself and tail-jumps here for lengths 129..240, with the
argument registers already in place: rdi = data, rsi = len,
rdx = seed. This module models the delegate body
(0x61c3230..0x61c3491, 609 bytes) exactly as written:

- acc = len * PRIME64_1
- eight opening stripes: for i in 0..7,
  acc += mix16(data + 16*i, SECRET + 16*i, seed)
- acc = avalanche(acc)
- middle stripes, only when len > 143: with nbRounds = len >> 4,
  for k in 0..nbRounds-9,
  acc += mix16(data + 128 + 16*k, SECRET + 3 + 16*k, seed)
  (the loop reads the secret at offset 3 + 16*k, not 128 + 16*k;
  the +3 offset is in the bytes, at 0x61c33f8 the loop's secret
  pointer starts at 0x97df0b and reads [ptr-8] / [ptr])
- final pair: acc += mix16(data + len - 16, SECRET + 119, seed)
- result = avalanche(acc)

mix16(data_off, secret_off, seed) is the family's shared lane pair:
x = (rd64(secret, secret_off) + seed) ^ rd64(data, data_off),
y = (rd64(secret, secret_off + 8) - seed) ^ rd64(data, data_off + 8),
and the contribution is fold(x, y) = lo(x*y) ^ hi(x*y) of the
128-bit product, all arithmetic mod 2^64.

avalanche(x): y = x ^ (x >> 37); y *= 0x165667b19e3779f9;
result = y ^ (y >> 32).

SECRET is the 192-byte table the binary holds at VA 0x97df00 in
.rodata (the same table the parent's opening stripes bake in as
immediates; the first sixteen pairs of constants in this body are
that table read back). The delegate reads it from memory only in
the middle loop; the opening stripes and the final pair use
immediates equal to table entries at the offsets named above.

The body contains no call instruction and writes nothing but its
own stack frame; every read stays inside [data, data+len) plus the
secret table, for lengths in the contract range 129..240. Outside
that range the parent never delegates here and this model does not
claim the behaviour (the opening stripes read data[0..128)
unconditionally).
"""


def _require_fields(*names):
    for name in names:
        if name not in globals():
            raise ValueError("state is missing field %r" % name)

MASK = (1 << 64) - 1
PRIME64_1 = 0x9E3779B185EBCA87
PRIME_MIX = 0x165667B19E3779F9

def _exact(value, name):
    if type(value) is not int:
        raise ValueError("%s must be an exact integer" % name)
    return value

SECRET = bytes.fromhex(
    "b8fe6c3923a44bbe7c01812cf721ad1cded46de9839097db7240a4a4"
    "b7b3671fcb79e64eccc0e578825ad07dccff7221b8084674f743248e"
    "e03590e6813a264c3c2852bb91c300cb88d0658b1b532ea371644897"
    "a20df94e3819ef46a9deacd8a8fa763fe39c343ff9dcbbc7c70b4f1d"
    "8a51e04bcdb45931c89f7ec9d9787364eac5ac8334d3ebc3c581a0ff"
    "fa1363eb170ddd51b7f0da49d316552629d4689e2b16be587d47a1f"
    "c8ff8b8d17ad031ce45cb3a8f95160428afd7fbcabb4b407e"
)


def _rd64(buf, off):
    return int.from_bytes(buf[off:off + 8], "little")


def _fold(x, y):
    _require_fields('MASK')
    p = (x & MASK) * (y & MASK)
    return ((p & MASK) ^ (p >> 64)) & MASK


def _mix16(data, data_off, secret_off, seed):
    _require_fields('MASK', 'SECRET', '_fold', '_rd64')
    x = ((_rd64(SECRET, secret_off) + seed) & MASK) ^ _rd64(data, data_off)
    y = ((_rd64(SECRET, secret_off + 8) - seed) & MASK) ^ _rd64(
        data, data_off + 8)
    return _fold(x, y)


def _avalanche(x):
    _require_fields('MASK', 'PRIME_MIX')
    x &= MASK
    x ^= x >> 37
    x = (x * PRIME_MIX) & MASK
    x ^= x >> 32
    return x & MASK


def _pinned(name, expected):
    # PRIME64_1 is the length multiplier delegate 0x61c3230 seeds its
    # accumulator with, PRIME_MIX the avalanche multiplier, SECRET the
    # 192-byte .rodata table its stripes read, and MASK the qword width
    # every lane wraps at: rebound or deleted, another seed, mix or
    # table passed as the recorded hash.
    if type(globals().get(name)) is not type(expected) or \
            globals().get(name) != expected:
        raise ValueError("%s constant is not the pinned value"
                         " (missing field or rebound)" % name)

def _pinned_constants():
    _pinned('MASK', 0xffffffffffffffff)
    _pinned('PRIME64_1', 0x9e3779b185ebca87)
    _pinned('PRIME_MIX', 0x165667b19e3779f9)
    _pinned('SECRET', bytes.fromhex(
            'b8fe6c3923a44bbe7c01812cf721ad1cded46de9839097db'
            '7240a4a4b7b3671fcb79e64eccc0e578825ad07dccff7221'
            'b8084674f743248ee03590e6813a264c3c2852bb91c300cb'
            '88d0658b1b532ea371644897a20df94e3819ef46a9deacd8'
            'a8fa763fe39c343ff9dcbbc7c70b4f1d8a51e04bcdb45931'
            'c89f7ec9d9787364eac5ac8334d3ebc3c581a0fffa1363eb'
            '170ddd51b7f0da49d316552629d4689e2b16be587d47a1fc'
            '8ff8b8d17ad031ce45cb3a8f95160428afd7fbcabb4b407e'))

def hash_delegate(data, seed):
    """Hash `data` (129..240 bytes) with the delegate at 0x61c3230."""
    # Exact bytes-like only, as in the sibling hash models: a
    # bytes/bytearray subclass can lie about the buffer, and a
    # wider-element memoryview would be flattened by bytes() into
    # a different byte string (and length) than the buffer holds
    # -- 65 uint16 elements spell 130 bytes and slip into the
    # 129..240 contract range the native len in rsi never had.
    _pinned_constants()
    _require_fields('MASK', 'PRIME64_1', '_avalanche', '_exact', '_mix16')
    if type(data) is memoryview:
        if data.ndim != 1 or data.format not in (None, "B", "b", "c"):
            raise TypeError("data must be a one-dimensional byte buffer")
        if not data.c_contiguous:
            # A strided view (memoryview(buf)[::2]) is still a
            # 1-d byte view in the contract length range, but
            # tobytes() gathers every second byte: the hash was
            # of a byte string that exists nowhere in the buffer,
            # while the delegate reads len contiguous bytes from
            # the pointer. Refuse the strided spelling.
            raise TypeError("data must be a contiguous byte buffer")
        data = data.tobytes()
    elif type(data) is bytes or type(data) is bytearray:
        # Identity, not membership: a bytes/bytearray subclass whose
        # metaclass lies in __eq__ passes `type(data) in (bytes,
        # bytearray)` (tuple membership compares with ==), so the
        # subclass the gate above refuses was admitted anyway.
        data = bytes(data)
    else:
        raise TypeError("data must be bytes-like")
    length = len(data)
    seed = _exact(seed, "seed") & MASK
    if not 129 <= length <= 240:
        # The parent delegates only 129..240 here (it handles
        # 0..128 itself). Outside that range the opening stripes
        # and the middle loop read past the input / secret table,
        # and _rd64's short slices would silently zero-pad those
        # reads into a plausible-looking hash.
        raise ValueError("data length must be in 129..240")
    acc = (length * PRIME64_1) & MASK
    for i in range(8):
        acc = (acc + _mix16(data, 16 * i, 16 * i, seed)) & MASK
    acc = _avalanche(acc)
    if length > 0x8F:
        nb_rounds = length >> 4
        for k in range(nb_rounds - 8):
            acc = (acc + _mix16(data, 128 + 16 * k, 3 + 16 * k,
                                seed)) & MASK
    acc = (acc + _mix16(data, length - 16, 119, seed)) & MASK
    return _avalanche(acc)
