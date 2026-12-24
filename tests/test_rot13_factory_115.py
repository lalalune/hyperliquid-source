"""Tests for the node #115 ROT13BlockCipher factory model (tools/rot13_factory_115.py).

Expectations are grounded in the binary (work/hl-node-115.bin):
  * 0x5ff7120 splits the spec at the first ':'; no colon -> block size 32.
  * The suffix is parsed base-10 (strtoull via 0x61d1540); empty or
    non-numeric suffixes are rejected.
  * Vtable slots 20/21 (0x5fef9b0 / 0x5fef9f0) add 13 (mod 256) to each of
    the first block_size bytes, with no alphabet check.
  * Map 0x65052c0 holds one entry, "block_size": type 22, verification 1,
    flags 0x400, offset 0.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from rot13_factory_115 import (  # noqa: E402
    DEFAULT_BLOCK_SIZE,
    GROUP_BASE_OFFSET,
    GROUP_MAP,
    GROUP_NAME,
    MAP_ENTRIES,
    OBJECT_SIZE,
    VTABLE,
    Rot13BlockCipher,
    SpecError,
    create_cipher,
    parse_block_size,
    rot13_block,
)


class TestParseBlockSize(unittest.TestCase):
    def test_no_colon_defaults_to_32(self):
        self.assertEqual(parse_block_size("ROT13"), 32)
        self.assertEqual(parse_block_size(""), 32)
        self.assertEqual(parse_block_size("anything-at-all"), 32)

    def test_colon_suffix_parsed_decimal(self):
        self.assertEqual(parse_block_size("ROT13:16"), 16)
        self.assertEqual(parse_block_size("x:0"), 0)
        self.assertEqual(parse_block_size("a:1"), 1)
        self.assertEqual(parse_block_size("ROT13:007"), 7)

    def test_first_colon_wins(self):
        # The factory splits at the FIRST ':'; "b:3" is not a number.
        with self.assertRaises(SpecError):
            parse_block_size("a:b:3")

    def test_empty_suffix_rejected(self):
        with self.assertRaises(SpecError):
            parse_block_size("ROT13:")

    def test_non_numeric_suffix_rejected(self):
        for bad in ("ROT13:abc", "ROT13:  ", "ROT13:+", "ROT13:-x"):
            with self.assertRaises(SpecError, msg=bad):
                parse_block_size(bad)

    def test_strtoull_suffix_semantics(self):
        # 0x61d1540 is __isoc23_strtoull base 10 plus one trailing-character
        # dispatch: leading whitespace/sign are consumed, an unrecognised
        # trailing character (and anything after it) is ignored, and a
        # single K/M/G/T letter shifts the u64 left by 10/20/30/40.
        self.assertEqual(parse_block_size("ROT13:16x"), 16)
        self.assertEqual(parse_block_size("ROT13: 16"), 16)
        self.assertEqual(parse_block_size("ROT13:+16"), 16)
        self.assertEqual(parse_block_size("ROT13:-1"), 2**64 - 1)
        self.assertEqual(parse_block_size("ROT13:1K"), 1 << 10)
        self.assertEqual(parse_block_size("ROT13:2m"), 2 << 20)
        self.assertEqual(parse_block_size("ROT13:1G"), 1 << 30)
        self.assertEqual(parse_block_size("ROT13:1t"), 1 << 40)
        self.assertEqual(parse_block_size("ROT13:1Kjunk"), 1 << 10)
        self.assertEqual(parse_block_size("ROT13:16777216T"), 0)  # shift wraps

    def test_overflow_rejected(self):
        with self.assertRaises(OverflowError):
            parse_block_size("ROT13:18446744073709551616")  # 2**64
        # A digit run past Python's int() conversion limit is still the
        # documented OverflowError, not int()'s ValueError.
        with self.assertRaises(OverflowError):
            parse_block_size("ROT13:" + "9" * 5000)
        # ...while a small value zero-padded past that limit parses, as
        # strtoull would return it.
        self.assertEqual(parse_block_size("ROT13:" + "0" * 5000 + "16"), 16)


class TestRot13Block(unittest.TestCase):
    def test_letters_shift_by_13(self):
        self.assertEqual(rot13_block(b"abc", 3), b"nop")

    def test_no_wraparound_at_z(self):
        # Byte-wise +13 does NOT wrap within the alphabet: 'n' + 13 is
        # '{', not 'a'. The binary transform is not letter-ROT13 and
        # not self-inverse.
        self.assertEqual(rot13_block(b"nop", 3), b"{|}")
        self.assertEqual(rot13_block(b"xyz", 3), bytes([0x85, 0x86, 0x87]))

    def test_only_first_n_bytes(self):
        self.assertEqual(rot13_block(b"abcd", 1), b"nbcd")
        self.assertEqual(rot13_block(b"abcd", 0), b"abcd")

    def test_no_alphabet_check(self):
        # The binary adds 13 to EVERY byte, not just letters.
        self.assertEqual(rot13_block(b" ", 1), b"-")  # 0x20 + 13 = 0x2d
        self.assertEqual(rot13_block(bytes([0xF5]), 1), bytes([0x02]))

    def test_block_size_read_at_qword_width(self):
        # The +0x20 size_t wraps: 2**64 + 2 transforms two bytes,
        # and the stored field reads back masked.
        self.assertEqual(rot13_block(b"abcd", (1 << 64) + 2), b"nocd")
        self.assertEqual(Rot13BlockCipher((1 << 64) + 2).block_size, 2)
        with self.assertRaises(ValueError):
            rot13_block(b"abcd", True)

    def test_short_buffer_rejected(self):
        with self.assertRaises(ValueError):
            rot13_block(b"ab", 3)


class TestCipherObject(unittest.TestCase):
    def test_layout_and_group(self):
        cipher = Rot13BlockCipher(32)
        self.assertEqual(cipher.vtable, VTABLE)
        self.assertEqual(cipher.size, OBJECT_SIZE)
        self.assertEqual(cipher.block_size, 32)
        group = cipher.groups[0]
        self.assertEqual(group["name"], GROUP_NAME)
        self.assertEqual(group["base_offset"], GROUP_BASE_OFFSET)
        self.assertEqual(group["map"], GROUP_MAP)
        self.assertEqual(
            group["entries"]["block_size"],
            {"type": 22, "verification": 1, "flags": 0x400, "offset": 0},
        )
        self.assertEqual(len(group["entries"]), 1)

    def test_group_entries_not_aliased_to_static_map(self):
        cipher = Rot13BlockCipher(2)
        cipher.groups[0]["entries"]["block_size"]["type"] = 999
        self.assertEqual(MAP_ENTRIES["block_size"]["type"], 22)
        fresh = Rot13BlockCipher(2)
        self.assertEqual(
            fresh.groups[0]["entries"]["block_size"]["type"], 22)

    def test_map_entry_constants(self):
        self.assertEqual(MAP_ENTRIES["block_size"]["type"], 22)
        self.assertEqual(MAP_ENTRIES["block_size"]["verification"], 1)
        self.assertEqual(DEFAULT_BLOCK_SIZE, 32)

    def test_create_replaces_slot(self):
        slot = [None]
        new, old = create_cipher("ROT13:16", slot)
        self.assertIs(slot[0], new)
        self.assertIsNone(old)
        self.assertEqual(new.block_size, 16)
        self.assertEqual(new.transform(b"abcd" + b"\x00" * 12),
                         b"nopq" + b"\x0d" * 12)
        prev, old = create_cipher("plain", slot)
        self.assertIs(slot[0], prev)
        self.assertIs(old, new)  # the old object is handed back for destroy
        self.assertEqual(prev.block_size, 32)



class TestNativeWidthExactness(unittest.TestCase):
    def test_payload_must_be_bytes_like(self):
        with self.assertRaises(ValueError):
            rot13_block([97, 98], 2)
        with self.assertRaises(ValueError):
            rot13_block(b"ab", True)

    def test_multi_byte_memoryview_reads_as_bytes(self):
        from array import array
        out = rot13_block(memoryview(array("H", [0x6261])), 2)
        self.assertEqual(out, bytes([97 + 13, 98 + 13]))
        self.assertEqual(rot13_block(bytearray(b"ab"), 2), out)

class TestSubclassSpellingsRefused(unittest.TestCase):
    def test_spec_str_subclass_refused(self):
        class EvilStr(str):
            def find(self, *args):
                return -1  # hides the colon, would default N to 32

        with self.assertRaises(SpecError):
            parse_block_size(EvilStr("ROT13:16"))
        for bad in (b"ROT13:16", 16, True, None):
            with self.assertRaises(SpecError, msg=repr(bad)):
                parse_block_size(bad)
        self.assertEqual(parse_block_size("ROT13:16"), 16)

    def test_buffer_subclass_refused(self):
        class EvilBytearray(bytearray):
            def __bytes__(self):
                return b"zz"  # not the bytes it holds

        with self.assertRaises(ValueError):
            rot13_block(EvilBytearray(b"ab"), 2)
        self.assertEqual(rot13_block(bytearray(b"ab"), 2), b"no")
        self.assertEqual(rot13_block(memoryview(b"ab"), 2), b"no")

    def test_out_slot_list_subclass_refused(self):
        class EvilList(list):
            def __setitem__(self, index, value):
                pass  # drops the replace

        slot = EvilList([None])
        with self.assertRaises(ValueError):
            create_cipher("ROT13:16", slot)
        self.assertIsNone(slot[0])
        with self.assertRaises(ValueError):
            create_cipher("ROT13:16", [])

    def test_strided_memoryview_refused(self):
        # bytes() compacts every other byte, so this view spells
        # b"ab" -- a buffer the caller never supplied contiguously.
        with self.assertRaises(ValueError):
            rot13_block(memoryview(b"axbx")[::2], 2)
        with self.assertRaises(ValueError):
            Rot13BlockCipher(2).transform(memoryview(b"axbx")[::2])
        self.assertEqual(rot13_block(memoryview(b"ab"), 2), b"no")
        self.assertEqual(rot13_block(b"ab", 2), b"no")

    def test_multidimensional_memoryview_refused(self):
        # A 2-D cast view is C-contiguous, so the strided guard
        # alone accepts it and bytes() flattens it into a 1-D
        # buffer the caller never supplied; a 0-d view likewise.
        with self.assertRaises(ValueError):
            rot13_block(memoryview(b"ab\x00\x00").cast("B", [2, 2]), 2)
        with self.assertRaises(ValueError):
            Rot13BlockCipher(2).transform(
                memoryview(b"ab\x00\x00").cast("B", [2, 2]))
        with self.assertRaises(ValueError):
            rot13_block(memoryview(b"a").cast("B", []), 1)
        self.assertEqual(rot13_block(memoryview(b"ab"), 2), b"no")


    def test_create_cipher_runs_old_destroy_after_store_and_reloads_slot(self):
        # fn-5ff7120.objdump.txt 0x5ff7296..0x5ff72a9:
        # *out_slot is updated before calling old's vtable+0x8 destructor,
        # and the return pointer is reloaded from *out_slot afterwards.
        seen_during_destroy = []
        replacement = Rot13BlockCipher(8)

        class OldCipher:
            def destroy(self):
                seen_during_destroy.append(slot[0])
                slot[0] = replacement

        old_obj = OldCipher()
        slot = [old_obj]
        returned, returned_old = create_cipher("ROT13:16", slot)
        self.assertEqual(len(seen_during_destroy), 1)
        self.assertIsInstance(seen_during_destroy[0], Rot13BlockCipher)
        self.assertEqual(seen_during_destroy[0].block_size, 16)
        self.assertIs(returned, replacement)
        self.assertIs(returned_old, old_obj)




import unittest as _unittest_2215
def _pinned_constants_refused_2215():
    # DEFAULT_BLOCK_SIZE rebound to 0 parsed 'rot13' to 0; VTABLE
    # deleted was never read by the parser.
    import rot13_factory_115 as mod
    names = ('DEFAULT_BLOCK_SIZE', 'MASK64', 'GROUP_NAME', 'GROUP_MAP',
             'GROUP_BASE_OFFSET', 'OBJECT_SIZE', 'VTABLE', 'MAP_ENTRIES',)
    saved = {name: getattr(mod, name) for name in names}
    def refused():
        try:
            mod.parse_block_size('rot13')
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
        mod.DEFAULT_BLOCK_SIZE = 0
        try:
            refused()
        finally:
            mod.DEFAULT_BLOCK_SIZE = saved['DEFAULT_BLOCK_SIZE']
        del mod.VTABLE
        try:
            refused()
        finally:
            mod.VTABLE = saved['VTABLE']
    finally:
        for name, value in saved.items():
            setattr(mod, name, value)
    assert mod.parse_block_size('rot13') == 32
    assert mod.parse_block_size('rot13:16') == 16
    assert mod.rot13_block(b'abc', 3) == b'nop'



class PinnedConstantsRefused2215(_unittest_2215.TestCase):
    def test_pinned_constants_refused_2215(self):
        _pinned_constants_refused_2215()

if __name__ == "__main__":
    unittest.main()
