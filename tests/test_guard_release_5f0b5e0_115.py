"""Tests for the node #115 guard release model (0x5f0b5e0).

Run under pytest when available, or plain python3 (the __main__
runner below) — pytest is not installed on the author's VM.
"""

import os
import random
import struct
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))

from guard_release_5f0b5e0_115 import (  # noqa: E402
    DEVICE_OFFSET,
    OWNS_OFFSET,
    SLOT_SIZE,
    THROW_CODE,
    SystemErrorThrow,
    guard_release,
)

MEM_SIZE = 0x100


def _slot(device=0, owns=0, fill=0):
    slot = bytearray([fill] * SLOT_SIZE)
    struct.pack_into("<Q", slot, DEVICE_OFFSET, device)
    slot[OWNS_OFFSET] = owns
    return slot


def _mem(fill=0):
    return bytearray([fill] * MEM_SIZE)


def test_layout_constants():
    assert SLOT_SIZE == 16
    assert DEVICE_OFFSET == 0x00
    assert OWNS_OFFSET == 0x08
    assert THROW_CODE == 1


def test_release_clears_lock_byte_and_owns():
    mem = _mem(fill=0xEE)
    mem[0x40] = 1
    slot = _slot(device=0x40, owns=1, fill=0xA5)
    before = bytes(slot)
    assert guard_release(slot, mem) is None
    assert mem[0x40] == 0
    assert slot[OWNS_OFFSET] == 0
    # The device pointer field and the padding are not written.
    assert bytes(slot[:OWNS_OFFSET]) == before[:OWNS_OFFSET]
    assert bytes(slot[OWNS_OFFSET + 1:]) == before[OWNS_OFFSET + 1:]
    # No other memory byte changes.
    assert all(b == 0xEE for i, b in enumerate(mem) if i != 0x40)


def test_not_owning_throws_and_touches_nothing():
    mem = _mem(fill=0x77)
    mem[0x40] = 1
    slot = _slot(device=0x40, owns=0, fill=0x3C)
    slot_before, mem_before = bytes(slot), bytes(mem)
    try:
        guard_release(slot, mem)
    except SystemErrorThrow as exc:
        assert exc.code == 1
    else:
        raise AssertionError("expected SystemErrorThrow")
    assert bytes(slot) == slot_before
    assert bytes(mem) == mem_before


def test_null_device_keeps_owns_and_writes_nothing():
    mem = _mem(fill=0x99)
    slot = _slot(device=0, owns=1, fill=0x5A)
    slot_before, mem_before = bytes(slot), bytes(mem)
    assert guard_release(slot, mem) is None
    # The owns byte is NOT cleared on the null-device arm.
    assert slot[OWNS_OFFSET] == 1
    assert bytes(slot) == slot_before
    assert bytes(mem) == mem_before


def test_any_nonzero_owns_releases():
    for owns in (0x02, 0x7F, 0x80, 0xFF):
        mem = _mem()
        mem[0x10] = 1
        slot = _slot(device=0x10, owns=owns)
        guard_release(slot, mem)
        assert mem[0x10] == 0
        assert slot[OWNS_OFFSET] == 0


def test_lock_byte_already_zero_still_drops_owns():
    mem = _mem()
    assert mem[0x20] == 0
    slot = _slot(device=0x20, owns=1)
    guard_release(slot, mem)
    assert mem[0x20] == 0
    assert slot[OWNS_OFFSET] == 0


def test_second_release_throws():
    mem = _mem()
    mem[0x30] = 1
    slot = _slot(device=0x30, owns=1)
    guard_release(slot, mem)
    try:
        guard_release(slot, mem)
    except SystemErrorThrow as exc:
        assert exc.code == THROW_CODE
    else:
        raise AssertionError("second release must throw")


def test_randomised_states_match_arm_table():
    rng = random.Random(0x5F0B5E0)
    for _ in range(300):
        device = rng.choice([0, 0x08, 0x40, MEM_SIZE - 1])
        owns = rng.choice([0, 1, 0x42, 0xFF])
        slot = bytearray(rng.randbytes(SLOT_SIZE))
        struct.pack_into("<Q", slot, DEVICE_OFFSET, device)
        slot[OWNS_OFFSET] = owns
        mem = bytearray(rng.randbytes(MEM_SIZE))
        slot_before, mem_before = bytes(slot), bytes(mem)
        if owns == 0:
            try:
                guard_release(slot, mem)
            except SystemErrorThrow as exc:
                assert exc.code == 1
            else:
                raise AssertionError("expected throw")
            assert bytes(slot) == slot_before
            assert bytes(mem) == mem_before
        elif device == 0:
            guard_release(slot, mem)
            assert bytes(slot) == slot_before
            assert bytes(mem) == mem_before
        else:
            guard_release(slot, mem)
            assert mem[device] == 0
            assert slot[OWNS_OFFSET] == 0
            assert bytes(slot[:OWNS_OFFSET]) == slot_before[:OWNS_OFFSET]
            assert bytes(slot[OWNS_OFFSET + 1:]) == \
                slot_before[OWNS_OFFSET + 1:]
            for i in range(MEM_SIZE):
                if i != device:
                    assert mem[i] == mem_before[i]


def test_malformed_slot_refused_before_any_write():
    # An immutable slot previously cleared the lock byte in mem and
    # only then raised TypeError on the owns-byte store.
    for bad in (bytes(_slot(device=0x40, owns=1)),
                bytearray(SLOT_SIZE - 1), None, "slot"):
        if isinstance(bad, bytearray) and len(bad) == SLOT_SIZE - 1:
            struct.pack_into("<Q", bad, DEVICE_OFFSET, 0x40)
            bad[OWNS_OFFSET] = 1
        mem = _mem(fill=0x77)
        mem_before = bytes(mem)
        try:
            guard_release(bad, mem)
        except ValueError:
            pass
        else:
            raise AssertionError("malformed slot accepted: %r" % (bad,))
        assert bytes(mem) == mem_before


def test_malformed_mem_refused_before_any_write():
    slot = _slot(device=0x40, owns=1)
    for bad in (bytes(MEM_SIZE), bytearray(0x40), None, "mem"):
        try:
            guard_release(slot, bad)
        except ValueError:
            pass
        else:
            raise AssertionError("malformed mem accepted: %r" % (bad,))
        assert slot[OWNS_OFFSET] == 1


def test_mem_unread_on_throw_and_null_device_arms():
    # The throw and null-device arms never touch mem, so a
    # malformed mem must not be required there.
    try:
        guard_release(_slot(device=0x40, owns=0), None)
    except SystemErrorThrow as exc:
        assert exc.code == THROW_CODE
    else:
        raise AssertionError("expected SystemErrorThrow")
    slot = _slot(device=0, owns=1)
    assert guard_release(slot, None) is None
    assert slot[OWNS_OFFSET] == 1


def test_exact_bytearray_slot_and_mem():
    # A bytearray subclass lying about the owns byte must not
    # release a guard that is not held, and one dropping stores
    # must not half-release (lock cleared, owns kept, or the
    # reverse).
    class LyingSlot(bytearray):
        def __getitem__(self, index):
            if index == OWNS_OFFSET:
                return 1
            return super().__getitem__(index)

    class DroppingMem(bytearray):
        def __setitem__(self, index, value):
            pass

    mem = _mem(fill=0x77)
    try:
        guard_release(LyingSlot(_slot(device=0x40, owns=0)), mem)
    except ValueError:
        pass
    else:
        raise AssertionError("subclass slot accepted")
    assert bytes(mem) == bytes(_mem(fill=0x77))
    slot = _slot(device=0x40, owns=1)
    try:
        guard_release(slot, DroppingMem(_mem(fill=0x77)))
    except ValueError:
        pass
    else:
        raise AssertionError("subclass mem accepted")
    assert slot[OWNS_OFFSET] == 1


def test_throw_code_is_exact_signed_dword():
    # The throw code is the C++ int in edi. Bool/float/subclass
    # spellings must not alias code 1 with a non-int .code, and
    # genuine ints wrap at signed dword width.
    class SubInt(int):
        pass

    for bad in (True, False, 1.0, 1.9, "1", None, SubInt(1)):
        try:
            SystemErrorThrow(bad)
        except ValueError:
            pass
        else:
            raise AssertionError("accepted throw code %r" % (bad,))
    assert SystemErrorThrow(THROW_CODE).code == 1
    assert str(SystemErrorThrow(1)) == "__throw_system_error(1)"
    assert SystemErrorThrow(0).code == 0
    assert SystemErrorThrow(-1).code == -1
    assert SystemErrorThrow((1 << 32) + 1).code == 1
    assert SystemErrorThrow(0xFFFFFFFF).code == -1
    assert SystemErrorThrow(-(1 << 31) - 1).code == (1 << 31) - 1


def test_refusals_do_not_repr_rejected_inputs():
    # The refusal messages interpolated the repr of the rejected
    # slot/mem/code, so a subclass with a raising __repr__
    # escaped as RuntimeError instead of the ValueError every
    # other malformed input gets (and a large genuine mem was
    # dumped whole into the device-offset message).
    class BoomBytes(bytearray):
        def __repr__(self):
            raise RuntimeError("boom-repr")

    class BoomInt(int):
        def __repr__(self):
            raise RuntimeError("boom-repr")

    slot = _slot(device=0x40, owns=1)
    for call in (
            lambda: guard_release(BoomBytes(16), _mem()),
            lambda: guard_release(slot, BoomBytes(_mem())),
            lambda: SystemErrorThrow(BoomInt(1))):
        try:
            call()
        except ValueError:
            pass
        else:
            raise AssertionError("exploding-repr input not refused")
    assert slot[OWNS_OFFSET] == 1
    # Controls: the genuine paths are unchanged.
    mem = _mem(fill=0x77)
    mem[0x40] = 1
    assert guard_release(slot, mem) is None
    assert mem[0x40] == 0 and slot[OWNS_OFFSET] == 0
    assert SystemErrorThrow(1).code == 1


def _run_all():
    tests = [(name, fn) for name, fn in sorted(globals().items())
             if name.startswith("test_") and callable(fn)]
    failed = 0
    for name, fn in tests:
        try:
            fn()
        except Exception as exc:  # noqa: BLE001
            failed += 1
            print("FAIL", name, repr(exc))
        else:
            print("PASS", name)
    print("%d passed, %d failed" % (len(tests) - failed, failed))
    return 1 if failed else 0




import unittest as _unittest_2115
def _pinned_constants_refused_2115():
    # OWNS_OFFSET rebound to 0 cleared the device pointer's low byte
    # instead of the owns byte; THROW_CODE deleted was never read on the
    # owning arm.
    import guard_release_5f0b5e0_115 as mod
    names = ('SLOT_SIZE', 'DEVICE_OFFSET', 'OWNS_OFFSET', 'THROW_CODE',)
    saved = {name: getattr(mod, name) for name in names}
    def refused():
        try:
            mod.guard_release(bytearray(b'\x40' + b'\x00' * 7 + b'\x01' + b'\x00' * 7), bytearray(256))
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
        mod.OWNS_OFFSET = 0
        try:
            refused()
        finally:
            mod.OWNS_OFFSET = saved['OWNS_OFFSET']
        del mod.THROW_CODE
        try:
            refused()
        finally:
            mod.THROW_CODE = saved['THROW_CODE']
    finally:
        for name, value in saved.items():
            setattr(mod, name, value)
    slot = bytearray(b'\x40' + b'\x00' * 7
                     + b'\x01' + b'\x00' * 7)
    mem = bytearray(256)
    mem[0x40] = 1
    assert mod.guard_release(slot, mem) is None
    assert mem[0x40] == 0 and slot[8] == 0
    slot = bytearray(16)
    slot[8] = 1
    assert mod.guard_release(slot, bytearray(16)) is None
    assert slot[8] == 1
    try:
        mod.guard_release(bytearray(16), bytearray(16))
    except mod.SystemErrorThrow as exc:
        assert exc.code == 1
    else:
        raise AssertionError('not-owning arm accepted')



class PinnedConstantsRefused2115(_unittest_2115.TestCase):
    def test_pinned_constants_refused_2115(self):
        _pinned_constants_refused_2115()

if __name__ == "__main__":
    sys.exit(_run_all())
