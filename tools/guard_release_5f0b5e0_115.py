"""Node #115 guard release (window 0x5f0b5e0) — literal model.

The window is the guard-release callee both merged allocation
packets cite "by contract, internals not modelled": the
shard-allocation window 0x5f117a0 and the allocation window
0x5f11c40 each call it twice from their shared cleanup pad, each
time on a 16-byte stack lock slot whose held-flag byte the pad has
just tested nonzero. The RE-002 vendor census registers this exact
FDE interval as the published-crate rebuild match for
librocksdb-sys 0.11.0+8.1.1
``std::unique_lock<rocksdb::SpinMutex>::unlock()``, and the body
below is exactly that shape, stated literally:

    slot layout (16 bytes, the argument in rdi):
        +0x00  device pointer (the lock byte's address)
        +0x08  owns byte (the held flag)
        +0x09..+0x0f  padding — never read or written in-window

    if owns == 0:
        call std::__throw_system_error(1) and never return
        (the push/mov/call tail at 0x5f0b5fa; the call is noreturn)
    device = qword at slot + 0
    if device != 0:
        byte at device <- 0        (the lock byte is cleared)
        owns byte <- 0             (the slot no longer owns)
    return                         (no value; rax holds the device
                                    pointer on the normal exits and
                                    is the throw scratch on the tail)

Note the null-device arm: with owns set and a null device pointer
the window writes nothing and returns with the owns byte still
set — it does NOT clear the flag on that path. Both caller pads
only reach the window with owns nonzero, so the throw arm is
unreachable from all four call sites; it is pinned anyway because
it is half of the window's contract for any other caller.

The model below takes the slot as a bytearray of 16 bytes and a
``mem`` bytearray standing in for the address space the device
pointer indexes: the pointer is interpreted as an offset into
``mem``. A throw is modelled by raising SystemErrorThrow with the
error code, leaving slot and memory untouched, exactly as the
native tail leaves them before the noreturn call.
"""

import struct
def _unpack_from_strict(fmt, buffer, offset=0):
    """struct.unpack_from with a non-negative offset.

    A negative offset does not raise: struct counts it back from the
    end of the buffer, so a computed offset that underflows on
    malformed input silently reads tail bytes and yields plausible
    wrong values instead of failing. Reject negative (and bool)
    offsets; every non-negative offset behaves exactly as
    struct.unpack_from.
    """
    import struct

    if isinstance(offset, bool) or not isinstance(offset, int):
        raise TypeError("unpack offset must be an int, not %r" % type(offset).__name__)
    if offset < 0:
        raise ValueError("unpack offset must be non-negative, got %d" % offset)
    return struct.unpack_from(fmt, buffer, offset)



SLOT_SIZE = 16
DEVICE_OFFSET = 0x00
OWNS_OFFSET = 0x08
THROW_CODE = 1


class SystemErrorThrow(Exception):
    """The window's tail call to std::__throw_system_error(code)."""

    def __init__(self, code):
        # The code is the C++ int argument in edi: a signed dword.
        # Exact int only -- bool/float/int-subclass spellings were
        # accepted with a .code that is not the int the message
        # prints (True and 1.9 both spelled code 1), and a value
        # past dword width kept bits the native argument never
        # had. Wrap genuine ints to signed 32-bit width.
        if type(code) is not int:
            # No repr of the rejected value: a subclass whose
            # __repr__ raises would escape as that exception
            # instead of this refusal.
            raise ValueError("throw code is not an integer value")
        code &= 0xFFFFFFFF
        if code >= 0x80000000:
            code -= 1 << 32
        super().__init__("__throw_system_error(%d)" % code)
        self.code = code


def _load_qword(buf, offset):
    return _unpack_from_strict("<Q", buf, offset)[0]


def guard_release(slot, mem):
    """Run the window over ``slot`` (bytearray of 16 bytes).

    ``mem`` is the byte space the device pointer indexes (the
    pointer is read as an offset into it); the byte at that offset
    is the lock byte. Returns None like the window. Raises
    SystemErrorThrow(1) on the not-owning arm, with slot and mem
    untouched.
    """
    # Refuse a malformed slot before any write lands: an immutable
    # or short slot would otherwise clear the lock byte in ``mem``
    # and only then raise on the owns-byte store, leaving a
    # half-released guard no run of the window can produce.
    # Exact bytearray only: a subclass can lie through
    # __getitem__ about the owns byte (releasing a guard that
    # is not held) and drop the owns store through
    # __setitem__ after the lock byte is already cleared.
    if type(slot) is not bytearray or len(slot) < SLOT_SIZE:
        # No repr of the rejected slot (exploding __repr__ on a
        # subclass would replace this refusal).
        raise ValueError(
            "slot must be a bytearray of at least %#x bytes"
            % SLOT_SIZE)
    if slot[OWNS_OFFSET] == 0:
        raise SystemErrorThrow(THROW_CODE)
    device = _load_qword(slot, DEVICE_OFFSET)
    if device != 0:
        # ``mem`` is read only on this arm (the throw and
        # null-device arms never touch it), so validate it here,
        # before the lock byte is cleared. Exact bytearray only:
        # a subclass dropping the lock-byte store through
        # __setitem__ would clear owns while the lock stays set.
        if type(mem) is not bytearray or device >= len(mem):
            # No repr of mem: same exploding-__repr__ escape, and
            # a genuine large mem would be dumped whole.
            raise ValueError(
                "device offset %#x names no byte of mem" % device)
        mem[device] = 0
        slot[OWNS_OFFSET] = 0
    return None
