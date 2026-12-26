import pathlib, sys, unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import x86_115


def window(raw):
    data = bytes(raw) + bytes(16)
    return lambda va, count: data[va:va + count]


RAX, RCX, RBX = 0, 1, 3
HEAP = x86_115.HEAP_BASE


class Crc32MovbeFencePrefetchTests(unittest.TestCase):
    def machine(self, raw, regs=None):
        machine = x86_115.Machine(None)
        for reg, value in (regs or {}).items():
            machine.regs[reg] = value
        return machine, x86_115.decode(window(raw), 0)

    def step(self, raw, regs=None):
        machine, row = self.machine(raw, regs)
        return machine, machine.step(row)

    def test_decode_crc32_and_movbe_forms(self):
        cases = (
            # crc32 eax, al / crc32 eax, ah / crc32 rax, byte [rbx]
            ([0xF2, 0x0F, 0x38, 0xF0, 0xC0], "crc32", 5, 4, 1),
            ([0xF2, 0x0F, 0x38, 0xF0, 0xC4], "crc32", 5, 4, 1),
            ([0xF2, 0x48, 0x0F, 0x38, 0xF0, 0x03], "crc32", 6, 8, 1),
            # crc32 eax, word [rbx] / crc32 eax, dword [rbx] /
            # crc32 rax, qword [rbx]: destination stays r32 without REX.W
            ([0xF2, 0x66, 0x0F, 0x38, 0xF1, 0x03], "crc32", 6, 4, 2),
            ([0xF2, 0x0F, 0x38, 0xF1, 0x03], "crc32", 5, 4, 4),
            ([0xF2, 0x48, 0x0F, 0x38, 0xF1, 0x03], "crc32", 6, 8, 8),
            # movbe load/store at 16/32/64 bits (cc unused)
            ([0x66, 0x0F, 0x38, 0xF0, 0x03], "movbe", 5, 2, None),
            ([0x0F, 0x38, 0xF0, 0x03], "movbe", 4, 4, None),
            ([0x48, 0x0F, 0x38, 0xF0, 0x03], "movbe", 5, 8, None),
            ([0x0F, 0x38, 0xF1, 0x03], "movbe", 4, 4, None),
        )
        for raw, op, size, width, cc in cases:
            row = x86_115.decode(window(raw), 0)
            self.assertEqual((row.op, row.size, row.width, row.cc),
                             (op, size, width, cc), raw)

    def test_decode_fences_prefetch_and_hint_nops(self):
        cases = (
            ([0x0F, 0xAE, 0xE8], "lfence", 3),
            ([0x0F, 0xAE, 0xF0], "mfence", 3),
            ([0x0F, 0xAE, 0xF8], "sfence", 3),
            ([0x0F, 0x18, 0x00], "prefetchnta", 3),   # [rax]
            ([0x0F, 0x18, 0x08], "prefetcht0", 3),
            ([0x0F, 0x18, 0x10], "prefetcht1", 3),
            ([0x0F, 0x18, 0x18], "prefetcht2", 3),
            ([0x0F, 0x18, 0x48, 0x40], "prefetcht0", 4),  # [rax+0x40]
            ([0x0F, 0x19, 0x00], "nop", 3),           # hint nop
            ([0x0F, 0x1D, 0xC0], "nop", 3),           # hint nop, mod=3
        )
        for raw, op, size in cases:
            row = x86_115.decode(window(raw), 0)
            self.assertEqual((row.op, row.size), (op, size), raw)

    def test_rejects_undefined_forms(self):
        for raw in (
            [0xF3, 0x0F, 0x38, 0xF0, 0xC0],   # F3 0F38 F0 is not crc32/movbe
            [0x0F, 0x38, 0xF0, 0xC0],         # movbe load is memory-only
            [0x0F, 0x38, 0xF1, 0xC0],         # movbe store is memory-only
            [0x66, 0xF2, 0x0F, 0x38, 0xF0, 0xC0],  # no 66 crc32 byte form
            [0x0F, 0x38, 0xF2, 0xC0],         # other 0F38 stays undecodable
            [0x0F, 0xAE, 0xE9],               # non-canonical fence rm
            [0x0F, 0xAE, 0x00],               # fxsave stays undecodable
            [0x0F, 0x18, 0xC0],               # prefetch is memory-only
            [0xF3, 0x0F, 0x18, 0x00],         # no rep prefetch
        ):
            with self.assertRaises(x86_115.EvidenceError, msg=raw):
                x86_115.decode(window(raw), 0)

    def test_crc32_known_vector_byte_at_a_time(self):
        # CRC32C check value: init 0xFFFFFFFF over "123456789" leaves
        # 0x1CF96D7C before the final xor (check value 0xE3069283).
        machine, _ = self.machine([0xF2, 0x0F, 0x38, 0xF0, 0xC1],
                                  {RAX: 0xFFFFFFFF})
        for byte in b"123456789":
            machine.regs[RCX] = byte
            machine.step(x86_115.decode(
                window([0xF2, 0x0F, 0x38, 0xF0, 0xC1]), 0))
        self.assertEqual(machine.regs[RAX], 0x1CF96D7C)

    def test_crc32_wide_sources_feed_low_byte_first(self):
        # One qword step over "12345678" then a byte step over "9"
        # reaches the same check value as nine byte steps.
        machine, row = self.machine([0xF2, 0x48, 0x0F, 0x38, 0xF1, 0x03],
                                    {RAX: 0xFFFFFFFF, RBX: HEAP})
        machine.memory.put_bytes(HEAP, b"12345678")
        machine.step(row)
        machine.regs[RCX] = ord("9")
        machine.step(x86_115.decode(window([0xF2, 0x0F, 0x38, 0xF0, 0xC1]), 0))
        self.assertEqual(machine.regs[RAX], 0x1CF96D7C)
        # A 16-bit source feeds exactly its two low bytes.
        machine, row = self.machine([0xF2, 0x66, 0x0F, 0x38, 0xF1, 0x03],
                                    {RAX: 0xFFFFFFFF, RBX: HEAP})
        machine.memory.put_bytes(HEAP, b"12....")
        machine.step(row)
        reference, _ = self.machine([0xF2, 0x0F, 0x38, 0xF0, 0xC1],
                                    {RAX: 0xFFFFFFFF})
        for byte in b"12":
            reference.regs[RCX] = byte
            reference.step(x86_115.decode(
                window([0xF2, 0x0F, 0x38, 0xF0, 0xC1]), 0))
        self.assertEqual(machine.regs[RAX], reference.regs[RAX])

    def test_crc32_high_byte_source_and_zero_extension(self):
        # crc32 eax, ah reads AH (0x34), not SPL; the r32 destination
        # write zero-extends, clearing the preset high half.
        machine, _ = self.step([0xF2, 0x0F, 0x38, 0xF0, 0xC4],
                               {RAX: 0xDEADBEEF00003400})
        reference, _ = self.machine([0xF2, 0x0F, 0x38, 0xF0, 0xC1],
                                    {RAX: 0x3400, RCX: 0x34})
        reference.step(x86_115.decode(window([0xF2, 0x0F, 0x38, 0xF0, 0xC1]), 0))
        self.assertEqual(machine.regs[RAX], reference.regs[RAX])
        self.assertLess(machine.regs[RAX], 1 << 32)

    def test_movbe_leaves_flags_alone(self):
        # MOVBE does not affect flags; CRC32 leaves them undefined
        # (see test_crc32_undefined_flags_x86_115.py).
        for raw, regs in (
            ([0x0F, 0x38, 0xF0, 0x03], {RBX: HEAP}),
        ):
            machine, row = self.machine(raw, regs)
            machine.memory.write(HEAP, 4, 0x11223344)
            machine.cf = machine.zf = True
            machine.unsupported_flags.add("of")
            machine.step(row)
            self.assertTrue(machine.cf)
            self.assertTrue(machine.zf)
            self.assertEqual(machine.unsupported_flags, {"of"})

    def test_movbe_load_and_store_byte_swap(self):
        machine, row = self.machine([0x48, 0x0F, 0x38, 0xF0, 0x03],
                                    {RBX: HEAP})
        machine.memory.write(HEAP, 8, 0x0102030405060708)
        machine.step(row)
        self.assertEqual(machine.regs[RAX], 0x0807060504030201)
        # 32-bit load zero-extends; 16-bit load touches only AX.
        machine, row = self.machine([0x0F, 0x38, 0xF0, 0x03],
                                    {RAX: 0xDEADBEEF00000000, RBX: HEAP})
        machine.memory.write(HEAP, 4, 0x11223344)
        machine.step(row)
        self.assertEqual(machine.regs[RAX], 0x44332211)
        machine, row = self.machine([0x66, 0x0F, 0x38, 0xF0, 0x03],
                                    {RAX: 0xAABBCCDDEEFF0011, RBX: HEAP})
        machine.memory.write(HEAP, 2, 0x1234)
        machine.step(row)
        self.assertEqual(machine.regs[RAX], 0xAABBCCDDEEFF3412)
        # Store writes the byte-swapped register.
        machine, row = self.machine([0x0F, 0x38, 0xF1, 0x03],
                                    {RAX: 0x11223344, RBX: HEAP})
        machine.step(row)
        self.assertEqual(machine.memory.read(HEAP, 4), 0x44332211)

    def test_fences_and_prefetch_touch_no_state(self):
        for raw in ([0x0F, 0xAE, 0xE8], [0x0F, 0xAE, 0xF0],
                    [0x0F, 0xAE, 0xF8], [0x0F, 0x18, 0x00],
                    [0x0F, 0x18, 0x48, 0x40], [0x0F, 0x19, 0x00]):
            # RAX=0 is unmapped: prefetch must not dereference it.
            machine, _ = self.step(raw, {RAX: 0, RBX: 0x1234})
            self.assertEqual(machine.regs[RAX], 0, raw)
            self.assertEqual(machine.regs[RBX], 0x1234, raw)
            self.assertFalse(machine.cf or machine.zf or machine.df, raw)


if __name__ == "__main__":
    unittest.main()
