"""Descriptor-qword regression tests for the node #115
MessagePack string writer model
(tools/msgpack_write_str_cf5d0_115.py, routine 0x57cf5d0).

Capacity (+0x00) and length (+0x10) are native 64-bit qwords.
write_str re-reads them after Buffer() construction, so values
mutated in from Python must wrap modulo 2**64 exactly as the
qword in the descriptor would.

Every capacity decision in the body is an unsigned compare of the
qword difference capacity - length (je at 0x57cf5f0, jbe at
0x57cf677/0x57cf6b1, ja at 0x57cf6cc), so a descriptor whose
length exceeds its capacity never grows. The interpreter-backed
class runs the real body bytes through tools/x86_115.py (the
binary is read, never executed) and compares it with the model.
"""
import sys
import unittest
from pathlib import Path

from tools.msgpack_write_str_cf5d0_115 import (
    GROWTH_ROUTINE,
    MASK64,
    MEMCPY_SLOT,
    ROUTINE,
    Buffer,
    OutsideAllocation,
    header_bytes,
    pinned_growth,
    write_str,
)

ROOT = Path(__file__).resolve().parents[1]
BINARY = ROOT / "artifacts/node/115/hl-node"


class TestDescriptorQwords(unittest.TestCase):
    def test_capacity_2_to_64_is_qword_zero_and_grows(self):
        buf = Buffer(capacity=0)
        buf.capacity = 1 << 64
        out = write_str(buf, b"hi", pinned_growth(buf))
        self.assertEqual(out, (2, 0))
        self.assertEqual(buf.grow_requests, [(0, 1)])
        self.assertEqual(buf.capacity, 8)
        self.assertEqual(buf.length, 3)
        self.assertEqual(buf.bytes(), b"\xa2hi")

    def test_capacity_minus_one_is_huge_qword_and_does_not_grow(self):
        buf = Buffer(capacity=16, contents=b"PRE")
        buf.capacity = -1
        out = write_str(buf, b"xy", pinned_growth(buf))
        self.assertEqual(out, (2, 0))
        self.assertEqual(buf.grow_requests, [])
        self.assertEqual(buf.capacity, MASK64)
        self.assertEqual(buf.length, 6)
        self.assertEqual(buf.bytes(), b"PRE\xa2xy")

    def test_length_above_2_to_64_appends_at_wrapped_offset(self):
        buf = Buffer(capacity=16, contents=b"PRE")
        buf.length = (1 << 64) + 2
        out = write_str(buf, b"xy", pinned_growth(buf))
        self.assertEqual(out, (2, 0))
        self.assertEqual(buf.grow_requests, [])
        self.assertEqual(buf.length, 5)
        self.assertEqual(buf.bytes(), b"PR\xa2xy")

    def test_bool_descriptor_fields_still_rejected(self):
        for field in ("capacity", "length"):
            with self.subTest(field=field):
                buf = Buffer(capacity=16, contents=b"PRE")
                setattr(buf, field, True)
                with self.assertRaises(ValueError):
                    write_str(buf, b"xy", pinned_growth(buf))


class TestUnsignedRemainingCapacity(unittest.TestCase):
    """length > capacity: the wrapped remaining capacity is huge."""

    def run_corrupt(self, capacity, length, payload):
        buf = Buffer(capacity=capacity)
        buf.length = length
        with self.assertRaises(OutsideAllocation):
            write_str(buf, payload, pinned_growth(buf))
        return buf

    def test_length_above_capacity_never_grows(self):
        for payload in (b"", b"z", b"a" * 40, b"a" * 300):
            with self.subTest(n=len(payload)):
                buf = self.run_corrupt(4, 10, payload)
                self.assertEqual(buf.grow_requests, [])
                self.assertEqual(buf.capacity, 4)

    def test_length_one_past_capacity_never_grows(self):
        buf = self.run_corrupt(8, 9, b"")
        self.assertEqual(buf.grow_requests, [])

    def test_wrapped_length_never_grows(self):
        # (16 - (2**64 - 1)) mod 2**64 = 17 >= 1: no growth.
        buf = self.run_corrupt(16, MASK64, b"")
        self.assertEqual(buf.grow_requests, [])

    def test_length_equal_to_capacity_still_grows(self):
        buf = Buffer(capacity=8, contents=b"01234567")
        write_str(buf, b"", pinned_growth(buf))
        self.assertEqual(buf.grow_requests, [(8, 1)])
        self.assertEqual(buf.bytes(), b"01234567\xa0")


DESC = 0x100
DATA = 0x10000
PAYLOAD = 0x200000
NEWDATA = 0x300000
MEMCPY_MARK = 0xC0DE0000
JA_PAYLOAD = 0x57CF6CC  # 77 28: ja to the payload growth call


def native_write_str(x, image, capacity, length, payload, prefix,
                     patches=None):
    """Run the #115 body 0x57cf5d0 on one descriptor state.

    Growth (0x5963a10) is served with the pinned policy and memcpy
    (GOT slot 0x64df508) as a plain copy. Returns the growth
    requests, the final +0x10 length and the bytes from the start
    offset to the final length (None when the length wrapped).
    """
    machine = x.Machine(image, patches)
    mem = machine.memory
    mem.reset()
    desc, base = x.HEAP_BASE + DESC, x.HEAP_BASE + DATA
    grows, alloc = [], {"base": base}

    def grow(mc):
        regs = mc.regs
        assert (regs[x.RDI], regs[x.RCX], regs[x.R8]) == (desc, 1, 1)
        grows.append((regs[x.RSI], regs[x.RDX]))
        new_cap = max(2 * mem.read(desc, 8), regs[x.RSI] + regs[x.RDX], 8)
        moved = x.HEAP_BASE + NEWDATA
        mem.put_bytes(moved, mem.bytes_at(alloc["base"], regs[x.RSI]))
        alloc["base"] = moved
        mem.write(desc, 8, new_cap)
        mem.write(desc + 8, 8, moved)

    def memcpy(mc):
        mem.copy(mc.regs[x.RDI], mc.regs[x.RSI], mc.regs[x.RDX])

    machine.calls[GROWTH_ROUTINE] = grow
    mem.statics[MEMCPY_SLOT] = MEMCPY_MARK
    machine.slots[MEMCPY_MARK] = memcpy
    mem.write(desc, 8, capacity & MASK64)
    mem.write(desc + 8, 8, base)
    mem.write(desc + 16, 8, length & MASK64)
    mem.put_bytes(base, prefix)
    mem.put_bytes(x.HEAP_BASE + PAYLOAD, payload or b"\0")
    rax = machine.run(ROUTINE, {x.RDI: desc, x.RSI: x.HEAP_BASE + PAYLOAD,
                                x.RDX: len(payload)})
    assert rax == 2
    final = mem.read(desc + 16, 8)
    start = length & MASK64
    written = None
    if final >= start:
        written = mem.bytes_at(alloc["base"] + start, final - start)
    return grows, final, written


@unittest.skipUnless(BINARY.is_file() and BINARY.stat().st_size > 1 << 20,
                     "node #115 binary absent")
class TestAgainstNodeBody(unittest.TestCase):
    """Differential against the interpreted #115 body 0x57cf5d0."""

    # (capacity, length, payload, prefix); prefix sizes the model
    # allocation for in-invariant rows.
    IN_INVARIANT = [
        (16, 3, b"xy", b"PRE"),
        (0, 0, b"hi", b""),
        (3, 3, b"a" * 40, b"PRE"),
        (4, 3, b"a" * 300, b"xyz"),
        (8, 0, bytes(range(256)) * 2, b""),
        (8, 8, b"", b"01234567"),
        (1 << 64, 0, b"hi", b""),
        (-1, 3, b"xy", b"PRE"),
        (16, (1 << 64) + 2, b"xy", b"PRE"),
    ]
    CORRUPT = [
        (4, 10, b""), (4, 10, b"z"), (4, 10, b"a" * 40),
        (4, 10, b"a" * 300), (8, 9, b""), (16, MASK64, b""),
    ]

    @classmethod
    def setUpClass(cls):
        sys.path.insert(0, str(ROOT / "tools"))
        import x86_115

        cls.x = x86_115
        cls.image = x86_115.load_image()

    def test_in_invariant_rows_match_byte_for_byte(self):
        for cap, length, payload, prefix in self.IN_INVARIANT:
            with self.subTest(cap=cap, length=length, n=len(payload)):
                grows, final, written = native_write_str(
                    self.x, self.image, cap, length, payload, prefix)
                buf = Buffer(capacity=max(16, len(prefix))
                             if cap < 0 or cap >> 64 else cap,
                             contents=prefix)
                buf.capacity, buf.length = cap, length
                write_str(buf, payload, pinned_growth(buf))
                start = length & MASK64
                self.assertEqual(buf.grow_requests, grows)
                self.assertEqual(buf.length, final)
                self.assertEqual(bytes(buf.data[start:buf.length]), written)

    def test_corrupt_rows_never_grow_natively(self):
        for cap, length, payload in self.CORRUPT:
            with self.subTest(cap=cap, length=length, n=len(payload)):
                grows, final, _ = native_write_str(
                    self.x, self.image, cap, length, payload, b"")
                header = len(header_bytes(len(payload)))
                self.assertEqual(grows, [])
                self.assertEqual(final,
                                 (length + header + len(payload)) & MASK64)
                buf = Buffer(capacity=cap)
                buf.length = length
                with self.assertRaises(OutsideAllocation):
                    write_str(buf, payload, pinned_growth(buf))
                self.assertEqual(buf.grow_requests, grows)

    def test_signed_compare_mutant_is_detected(self):
        # Control: patching the payload ja (0x77) to jg (0x7f) makes
        # the body compare signed, the pre-fix model behaviour; it
        # then grows for the corrupt row the real body does not.
        grows, _, _ = native_write_str(
            self.x, self.image, 4, 10, b"z", b"",
            patches={JA_PAYLOAD: 0x7F})
        self.assertEqual(grows, [(11, 1)])
        real, _, _ = native_write_str(self.x, self.image, 4, 10, b"z", b"")
        self.assertEqual(real, [])
        self.assertEqual(self.image.blob[self.image.offset(JA_PAYLOAD)], 0x77)


if __name__ == "__main__":
    unittest.main()
