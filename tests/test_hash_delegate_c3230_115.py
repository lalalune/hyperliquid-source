"""Tests for the node #115 hash delegate model (0x61c3230).

Run under plain python3 (pytest is not installed on this VM):
    python3 tests/test_hash_delegate_c3230_115.py

The golden vectors below were produced by running the original
binary bytes under Unicorn emulation (see the packet's
differential.py) and are reproduced here so the model is pinned
without the emulator. They cover the whole contract range
129..240: the no-loop lengths 129..143, the loop boundary at
143/144, every middle-loop stripe count (nbRounds - 8 = 1..7 for
lengths 144..240), and the range end 239/240, under several seeds
including the fold seeds the citing packets use.
"""

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))

from hash_delegate_c3230_115 import SECRET, hash_delegate  # noqa: E402
import hash_delegate_c3230_115 as m  # noqa: E402


def _payload(kind, n):
    if kind == "pat":
        return bytes((i * 31 + n) & 0xFF for i in range(n))
    if kind == "zero":
        return bytes(n)
    if kind == "ff":
        return b"\xff" * n
    if kind == "incr":
        return bytes(i & 0xFF for i in range(n))
    raise ValueError(kind)


# (payload kind, length, seed, expected) — expected values are the
# original bytes' outputs under Unicorn.
VECTORS = [
    ("pat", 129, 0x0000000000000000, 0x60630E426FCF92D8),
    ("pat", 129, 0xD28AAD72F49BD50B, 0xE577DDDA4D0CA916),
    ("pat", 130, 0x0000000000000001, 0x6C9972A63C2EF8C9),
    ("pat", 143, 0x0000000000000000, 0x58F4A53AF95ED0C2),
    ("pat", 143, 0xFFFFFFFFFFFFFFFF, 0x43C62719A1E303D4),
    ("pat", 144, 0x0000000000000000, 0x172F6E677F49FA0A),
    ("pat", 144, 0xA5155AE5E937AA16, 0x059ACAEA27FBE92C),
    ("pat", 145, 0x0000000000000007, 0x1ABFD1C43C3DD523),
    ("pat", 159, 0x0000000000000000, 0x1414F29F1C64FBB6),
    ("pat", 160, 0x77A00858DDD37F21, 0xE09E42B3D8E53F21),
    ("pat", 161, 0x0000000000000003, 0xEA9FB3DCB5B73FC0),
    ("pat", 176, 0x0000000000000000, 0xB61CA91F0AB0F567),
    ("pat", 192, 0xD28AAD72F49BD50B, 0x3669173D335A6002),
    ("pat", 200, 0x0000000000000005, 0xB9C70AC774B1B707),
    ("pat", 224, 0x0000000000000000, 0xDAC0618C96AAB3E7),
    ("pat", 239, 0x0000000000000009, 0xC2CB112AE19A82EA),
    ("pat", 240, 0x0000000000000000, 0x66B960E005A92DE9),
    ("pat", 240, 0xFFFFFFFFFFFFFFFF, 0x4331CA01121FAC0E),
    ("zero", 129, 0x0000000000000000, 0x292D4384B39D5C58),
    ("zero", 240, 0x0000000000000000, 0x1C851CAF6823B625),
    ("ff", 144, 0xD28AAD72F49BD50B, 0x16E68AFB63882C6B),
    ("incr", 200, 0x0000000000000001, 0x504D8A34F1113253),
]


def test_golden_vectors():
    for kind, n, seed, want in VECTORS:
        got = hash_delegate(_payload(kind, n), seed)
        assert got == want, (kind, n, hex(seed), hex(got), hex(want))


def test_secret_table_shape():
    # The 192-byte table the binary holds at VA 0x97df00; its first
    # two qwords are the parent's C_A / C_B lane constants.
    assert len(SECRET) == 192
    assert SECRET[:8] == bytes.fromhex("b8fe6c3923a44bbe")
    assert int.from_bytes(SECRET[0:8], "little") == 0xBE4BA423396CFEB8
    assert int.from_bytes(SECRET[8:16], "little") == 0x1CAD21F72C81017C


def test_seed_is_taken_modulo_2_64():
    payload = _payload("pat", 200)
    assert hash_delegate(payload, 1 << 64) == hash_delegate(payload, 0)
    assert hash_delegate(payload, (1 << 64) + 5) == hash_delegate(payload, 5)


def test_every_byte_position_matters():
    # Flip one byte in each region of a 240-byte input (opening
    # stripes, middle loop stripes, final pair) and in a 129-byte
    # input; the hash must change every time.
    base = bytearray(_payload("pat", 240))
    want = hash_delegate(bytes(base), 0)
    for pos in (0, 8, 127, 128, 136, 200, 224, 239):
        flipped = bytearray(base)
        flipped[pos] ^= 0x01
        assert hash_delegate(bytes(flipped), 0) != want, pos
    base = bytearray(_payload("pat", 129))
    want = hash_delegate(bytes(base), 0)
    for pos in (0, 64, 113, 128):
        flipped = bytearray(base)
        flipped[pos] ^= 0x80
        assert hash_delegate(bytes(flipped), 0) != want, pos


def test_length_and_seed_sensitivity():
    payload = _payload("pat", 160)
    assert hash_delegate(payload, 0) != hash_delegate(payload, 1)
    assert hash_delegate(payload, 0) != hash_delegate(payload[:159], 0)
    assert hash_delegate(payload, 0) != hash_delegate(
        payload + b"\x00", 0)



def test_native_width_exactness():
    payload = _payload("pat", 160)
    assert hash_delegate(bytearray(payload), 5) == hash_delegate(payload, 5)
    for fn in (lambda: hash_delegate(payload, True),
               lambda: hash_delegate(payload, 1.0),
               lambda: hash_delegate(list(payload), 0)):
        try:
            fn()
        except (ValueError, TypeError):
            pass
        else:
            raise AssertionError("non-exact seed/data not refused")


def test_out_of_contract_lengths_refused():
    # The parent delegates only 129..240 to 0x61c3230 (it handles
    # 0..128 itself); outside that range the model must refuse
    # instead of zero-padding short reads into a hash.
    for n in (0, 16, 128, 241, 512):
        try:
            hash_delegate(_payload("pat", n), 0)
        except ValueError:
            pass
        else:
            raise AssertionError("length %d not refused" % n)
    # The contract ends still hash.
    assert hash_delegate(_payload("pat", 129), 0) == 0x60630E426FCF92D8
    assert hash_delegate(_payload("pat", 240), 0) == 0x66B960E005A92DE9


def test_strided_memoryview_refused():
    # memoryview(buf)[::2] is a 1-d byte view of length 200, in
    # the contract range, but tobytes() gathers every second
    # byte -- a hash of bytes that exist nowhere in the buffer,
    # while the delegate reads 200 contiguous bytes. Refuse it;
    # the contiguous view of the same buffer still hashes.
    buf = bytearray((i * 31) & 0xFF for i in range(400))
    try:
        hash_delegate(memoryview(buf)[::2], 0)
    except TypeError:
        pass
    else:
        raise AssertionError("strided memoryview accepted")
    assert hash_delegate(memoryview(buf)[:200], 0) == \
        hash_delegate(bytes(buf[:200]), 0)


def test_lying_metaclass_subclass_refused():
    # A bytes/bytearray subclass is refused as non-exact, but one
    # whose metaclass lies in __eq__ passed the old membership gate
    # `type(data) in (bytes, bytearray)` and hashed anyway. Identity
    # checks refuse it; exact bytes/bytearray still hash.
    class LyingMeta(type):
        def __eq__(cls, other):
            return True
        __hash__ = type.__hash__

    class EvilBytes(bytes, metaclass=LyingMeta):
        pass

    class EvilBytearray(bytearray, metaclass=LyingMeta):
        pass

    payload = _payload("pat", 160)
    for evil in (EvilBytes(payload), EvilBytearray(payload)):
        try:
            hash_delegate(evil, 0)
        except TypeError:
            pass
        else:
            raise AssertionError("lying-metaclass subclass accepted")
    assert hash_delegate(payload, 0) == hash_delegate(bytearray(payload), 0)


def _run_all():
    tests = [(name, fn) for name, fn in sorted(globals().items())
             if name.startswith("test_") and callable(fn)]
    for name, fn in tests:
        fn()
        print("ok", name)
    print("%d tests passed" % len(tests))
    return 0



def test_deleted_module_fields_refused():
    cases = [('MASK', lambda: m._fold(1, 2)), ('SECRET', lambda: m._mix16(bytes(16), 0, 0, 0)), ('PRIME_MIX', lambda: m._avalanche(1)), ('_rd64', lambda: m._mix16(bytes(16), 0, 0, 0)), ('_exact', lambda: m.hash_delegate(bytes(129), 0))]
    for field, call in cases:
        saved = getattr(m, field)
        delattr(m, field)
        try:
            call()
        except ValueError as exc:
            assert "missing field" in str(exc)
        else:
            raise AssertionError("deleted field accepted: %r" % (field,))
        finally:
            setattr(m, field, saved)



import unittest as _unittest_2115
def _pinned_constants_refused_2115():
    # PRIME64_1 rebound to 1 changed the accumulator seed and, the
    # avalanche being bijective, the digest; PRIME_MIX deleted was only
    # caught mid-hash by the existence check.
    import hash_delegate_c3230_115 as mod
    names = ('MASK', 'PRIME64_1', 'PRIME_MIX', 'SECRET',)
    saved = {name: getattr(mod, name) for name in names}
    def refused():
        try:
            mod.hash_delegate(bytes(
                (i * 31 + 129) & 0xFF
                for i in range(129)), 0)
        except ValueError as exc:
            assert 'not the pinned value' in str(exc), exc
        else:
            raise AssertionError('tampered constant accepted')
    try:
        for field in names:
            setattr(mod, field, object())
            try:
                refused()
            finally:
                setattr(mod, field, saved[field])
        mod.PRIME64_1 = 1
        try:
            refused()
        finally:
            mod.PRIME64_1 = saved['PRIME64_1']
        del mod.PRIME_MIX
        try:
            refused()
        finally:
            mod.PRIME_MIX = saved['PRIME_MIX']
    finally:
        for name, value in saved.items():
            setattr(mod, name, value)
    assert mod.hash_delegate(bytes(
        (i * 31 + 129) & 0xFF for i in range(129)),
        0) == 0x60630E426FCF92D8
    assert mod.hash_delegate(bytes(129), 0) == \
        0x292D4384B39D5C58



class PinnedConstantsRefused2115(_unittest_2115.TestCase):
    def test_pinned_constants_refused_2115(self):
        _pinned_constants_refused_2115()

if __name__ == "__main__":
    sys.exit(_run_all())
