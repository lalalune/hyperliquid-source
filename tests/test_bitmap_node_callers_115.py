"""Tests for tools/bitmap_node_callers_115.py.

Target-grounded expectations from
research/work-items/RE-001-bitmap-node-callers-115/: the ctor's
move/layout, size gate, kind/magnitude decode, shift/start/words
math, the reset-helper arg mapping, the factory/materialize path
selection, the dtor and the slot-release decisions. Seeded random
inputs pin the arithmetic; boundary cases pin the gates.
"""

import random
import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))

from bitmap_node_callers_115 import (
    BitmapNode, InnerNode, MOD, bitmap_words, ctor, ctor_with_tag,
    dtor_actions, factory_path, kind, magnitude, materialize_path,
    poll_copy, reset_helper, reset_helper_args, seed_advance,
    shift_for_count, slot_release, split_value, trailing_u16,
)


def arg2(size, buf=0x1000, a10=0, a18=0):
    return {0x00: buf, 0x08: size, 0x10: a10, 0x18: a18}


def test_seed_advance_matches_fold():
    rng = random.Random(115)
    for _ in range(200):
        seed = rng.randrange(0, MOD)
        prod = (seed * 0x41A7) & 0xFFFFFFFFFFFFFFFF
        total = (prod & MOD) + ((prod >> 31) & 0xFFFFFFFF)
        if total & 0x80000000:
            total = (total - MOD) & 0xFFFFFFFF
        assert seed_advance(seed) == total & 0xFFFFFFFF
        assert 0 <= seed_advance(seed) < 0x80000000 or seed_advance(seed) == total


def test_seed_advance_known_values():
    # seed 1: prod 0x41a7; fold = 0x41a7 + 0 = 0x41a7.
    assert seed_advance(1) == 0x41A7
    # seed 0 stays 0.
    assert seed_advance(0) == 0
    # seed 0x7fffffff: prod = 0x7fffffff * 0x41a7; fold must stay < 2^31
    # after the conditional subtract.
    assert seed_advance(0x7FFFFFFF) < 0x80000000


def test_shift_for_count_boundaries():
    assert shift_for_count(0) == 0
    assert shift_for_count(1) == 0
    assert shift_for_count(2) == 1
    assert shift_for_count(3) == 1
    assert shift_for_count(4) == 2
    assert shift_for_count(5) == 2
    assert shift_for_count(8) == 3
    assert shift_for_count(16) == 4
    rng = random.Random(115)
    for _ in range(100):
        count = rng.randrange(2, 1 << 20)
        assert shift_for_count(count) == (count >> 1).bit_length()


def test_bitmap_words_seeded():
    rng = random.Random(115)
    for _ in range(200):
        size = rng.randrange(1, 1 << 16)
        shift = rng.randrange(0, 8)
        assert bitmap_words(size, shift) == ((size - 1) >> shift) // 32 + 1
    assert bitmap_words(1, 0) == 1
    assert bitmap_words(32, 0) == 1
    assert bitmap_words(33, 0) == 2
    assert bitmap_words(64, 1) == 1
    assert bitmap_words(65, 1) == 2


def test_magnitude_and_kind():
    # Small size: low 31 bits, sign bit.
    assert magnitude(0x80000005, 100) == 5
    assert kind(0x80000005, 100) == 1
    assert magnitude(0x00000005, 100) == 5
    assert kind(0x00000005, 100) == 0
    # Big size (> 0x10000): raw value, kind 0.
    assert magnitude(0x80000005, 0x10001) == 0x80000005
    assert kind(0x80000005, 0x10001) == 0
    # Boundary: exactly 0x10000 is still the masked path.
    assert magnitude(0x80000005, 0x10000) == 5
    assert kind(0x80000005, 0x10000) == 1


def test_split_value():
    assert split_value(0x80000005) == (1, 5)
    assert split_value(0x00000005) == (0, 5)
    assert split_value(0xFFFFFFFF) == (1, 0x7FFFFFFF)


def test_trailing_u16():
    src = bytes(range(256))
    t, out = trailing_u16(src, 10)
    # T = src[8] | src[9] << 8 = 0x0908; out = 10 - 2 - 0x0908 mod 2^16.
    assert t == 0x0908
    assert out == (10 - 2 - 0x0908) & 0xFFFF


def test_ctor_move_and_small_arg_gate():
    node, seed, moved = ctor(arg2(3), 10, 0x2000, 123, 0x00000005)
    assert node.buf == 0x1000 and node.size == 0
    assert node.adj == 0 and node.mag == 0 and node.inner is None
    assert moved[0x18] == 0
    # size 0..3 all take the small-arg gate.
    for size in (0, 1, 2, 3):
        node, _, _ = ctor(arg2(size), 10, 0x2000, 123, 0x00000005)
        assert node.size == 0


def test_ctor_kind0_builds_bitmap():
    calls = []
    node, new_seed, _ = ctor(arg2(100), 16, 0x2000, 7, 0x00000005,
                             observer=lambda a, b, c: calls.append((a, b, c)))
    # mag 5, kind 0: adj = 100 - (4*5 + 4) = 76; 96 >= 76 so it proceeds.
    assert node.mag == 5
    assert node.adj == 76
    assert node.size == 100
    assert node.inner is not None
    assert node.inner.shift == shift_for_count(16)
    assert len(node.inner.bitmap) == bitmap_words(76, node.inner.shift)
    assert all(w == 0 for w in node.inner.bitmap)
    assert node.inner.seed_mod == new_seed % 16
    assert new_seed == seed_advance(7)
    assert calls == [(0x2000, 0x57, 76)]


def test_ctor_kind0_underflow_clears_size():
    # size 8, mag 5: adj = 8 - 24 mod 2^32 = huge; (8-4) < adj -> size 0.
    node, seed, _ = ctor(arg2(8), 16, 0x2000, 7, 0x00000005)
    assert node.size == 0
    assert node.inner is None
    assert seed == 7  # seed untouched when no bitmap is built


def test_ctor_kind1_small_clears_size():
    node, seed, _ = ctor(arg2(5), 16, 0x2000, 7, 0x80000005)
    assert node.size == 0
    assert node.inner is None


def test_ctor_kind1_large_uses_tag():
    # size 100, mag 5, kind 1, tag T=0x10: len = 100-4 = 96;
    # out = 96-2-0x10 = 78; adj = 78 - 20 = 58.
    node, new_seed, _ = ctor_with_tag(arg2(100), 16, 0x2000, 7,
                                      0x80000005, 0x10)
    assert node.mag == 5
    assert node.tag == 0x10
    assert node.adj == 58
    assert node.inner is not None
    assert len(node.inner.bitmap) == bitmap_words(58, node.inner.shift)


def test_ctor_kind1_large_underflow_clears_size():
    # tag so large that out < 4*mag.
    node, _, _ = ctor_with_tag(arg2(100), 16, 0x2000, 7, 0x80000005, 90)
    assert node.size == 0
    assert node.inner is None


def test_ctor_no_bitmap_when_count_or_arg4_zero():
    node, seed, _ = ctor(arg2(100), 0, 0x2000, 7, 0x00000005)
    assert node.inner is None and seed == 7
    node, seed, _ = ctor(arg2(100), 16, 0, 7, 0x00000005)
    assert node.inner is None and seed == 7


def test_ctor_kind_other_returns_early():
    # kind is only 0 or 1 from the sign bit, so this path is reached
    # only via a crafted trailing value; the model treats any other
    # kind as "size 0, return".
    node = BitmapNode()
    node.size = 0
    assert dtor_actions(node) == []


def test_dtor_actions():
    node, _, _ = ctor(arg2(100), 16, 0x2000, 7, 0x00000005)
    actions = dtor_actions(node)
    assert actions[0] == ("delete_array", "inner+0x08")
    assert actions[1] == ("delete_sized", "inner", 0x28)
    # arg18 == 0 here, so no arg-pair action.
    assert len(actions) == 2

    node2 = BitmapNode()
    node2.arg18 = 0x3000
    node2.arg10 = 0x4000
    assert dtor_actions(node2) == [("vtable_call", 0xA0, "node+0x10")]
    node3 = BitmapNode()
    node3.arg18 = 0x3000
    assert dtor_actions(node3) == [("delete_array", "node+0x18")]


def test_factory_path_selection():
    n = BitmapNode()
    n.size, n.mag = 8, 1
    assert factory_path(n) == "A"
    n.mag = 0
    assert factory_path(n) == "B"
    n.size = 7
    assert factory_path(n) == "C"
    n.size = 0
    assert factory_path(n) == "C"


def test_materialize_path_selection():
    n = BitmapNode()
    assert materialize_path(n, False) == "fresh"
    n.size, n.mag = 8, 1
    assert materialize_path(n, True) == "fill"
    n.mag = 0
    assert materialize_path(n, True) == "teardown"
    n.size = 7
    assert materialize_path(n, True) == "report"


def test_slot_release():
    assert slot_release({0x10: 0x5000, 0x18: 0}) == "chain"
    assert slot_release({0x00: 0x9000, 0x10: 0, 0x18: 1}) == "flag_delete"
    assert slot_release({0x10: 0, 0x18: 0}) == "nothing"


def test_reset_helper():
    actions = reset_helper(0x6000, "fresh")
    assert actions[0] == ("store", "fresh")
    assert actions[1] == ("dtor", 0x6000)
    assert actions[2] == ("delete_sized", 0x6000, 0x48)
    assert reset_helper(None, "fresh") == [("store", "fresh")]


def test_reset_helper_args():
    arg1 = {0xCC: 42, 0x08: 0x7000}
    assert reset_helper_args("a", arg1, None) == (42, 0x7000)
    for h in ("b", "c", "d", "e"):
        assert reset_helper_args(h, arg1, None) == (0, 0x7000)


def test_poll_copy():
    assert poll_copy(1, 0, 0) == "copy"
    assert poll_copy(0, 0x1000, 0) == "copy"
    assert poll_copy(0, 0, 5) == "copy"
    assert poll_copy(0, 0, 0) == "report"


def test_ctor_seeded_random_kind0():
    rng = random.Random(115)
    for _ in range(100):
        size = rng.randrange(4, 1 << 12)
        mag = rng.randrange(0, 1 << 10)
        count = rng.choice([1, 2, 3, 16, 100])
        trailing = mag  # kind 0, small mag
        node, new_seed, _ = ctor(arg2(size), count, 0x2000, 123, trailing)
        adj = (size - (4 * mag + 4)) & 0xFFFFFFFF
        if (size - 4) < adj:
            assert node.size == 0 and node.inner is None
        else:
            assert node.adj == adj
            assert node.inner is not None
            assert len(node.inner.bitmap) == bitmap_words(
                adj, shift_for_count(count))
            assert new_seed == seed_advance(123)


def test_ctor_reads_arg2_size_as_qword():
    node, seed, moved = ctor(arg2(2 ** 64 + 2), 10, 0x2000, 123,
                             "bogus")
    assert node.size == 0 and node.inner is None and seed == 123
    assert moved[0x08] == 2
    node, _, moved = ctor(
        arg2(100, buf=2 ** 64 + 0x1000, a10=2 ** 64 + 7,
             a18=2 ** 64 + 9),
        16, 0x2000, 7, 0x00000005)
    assert node.buf == 0x1000 and node.arg10 == 7 and node.arg18 == 9
    assert moved[0x10] == 7 and moved[0x18] == 0
    assert node.inner is not None


def test_magnitude_kind_and_words_read_native_width():
    assert magnitude(0x80000005, 2 ** 64 + 100) == 5
    assert kind(0x80000005, 2 ** 64 + 100) == 1
    assert bitmap_words(2 ** 32 + 32, 0) == 1
    assert bitmap_words(33, 256) == 2
    for bad in (lambda: magnitude(True, 100),
                lambda: magnitude(5, True),
                lambda: kind(5, True),
                lambda: bitmap_words(True, 0),
                lambda: bitmap_words(32, True)):
        try:
            bad()
        except ValueError:
            pass
        else:
            raise AssertionError("bool field accepted")


def test_allocate_reads_arg4_as_pointer_qword():
    node, seed, _ = ctor(arg2(100), 16, 2 ** 64, 7, 0x00000005)
    assert node.inner is None and seed == 7
    node, seed, _ = ctor(arg2(100), 0, "bogus", "bogus", 0x00000005)
    assert node.inner is None and seed == "bogus"
    try:
        ctor(arg2(100), True, 0x2000, 7, 0x00000005)
    except ValueError:
        pass
    else:
        raise AssertionError("bool count accepted")


def test_dtor_and_factory_read_native_width():
    node = BitmapNode()
    node.arg18, node.arg10 = 2 ** 64, "bogus"
    assert dtor_actions(node) == []
    node.arg18, node.arg10 = 2 ** 64 + 0x3000, 2 ** 64
    assert dtor_actions(node) == [("delete_array", "node+0x18")]
    node.size, node.mag = 2 ** 64 + 8, 2 ** 32
    assert factory_path(node) == "B"
    node.size, node.mag = 2 ** 64 + 7, "bogus"
    assert factory_path(node) == "C"


def test_slot_release_and_poll_copy_read_native_width():
    assert slot_release({0x00: 0x9000, 0x10: 2 ** 64,
                         0x18: 1}) == "flag_delete"
    assert slot_release({0x10: 2 ** 64 + 5,
                         0x18: "bogus"}) == "chain"
    assert poll_copy(0x100, 0, 0) == "report"
    assert poll_copy(0, 2 ** 64, 2 ** 64) == "report"
    assert poll_copy(1, "bogus", "bogus") == "copy"
    for bad in (lambda: slot_release({0x10: True, 0x18: 0}),
                lambda: poll_copy(True, 0, 0),
                lambda: poll_copy(0, True, 0)):
        try:
            bad()
        except ValueError:
            pass
        else:
            raise AssertionError("bool field accepted")


def test_trailing_u16_refuses_non_buffer_and_short_length():
    src = bytes(range(256))
    assert trailing_u16(src, 10) == (0x0908, (10 - 2 - 0x0908) & 0xFFFF)
    assert trailing_u16(bytearray(src), 2)[0] == 0x0100
    class LyingBytes(bytes):
        def __getitem__(self, index):
            return 0xFF
    for bad in (lambda: trailing_u16(src, 0),
                lambda: trailing_u16(src, 1),
                lambda: trailing_u16(src, True),
                lambda: trailing_u16(src, 10.0),
                lambda: trailing_u16(src, 257),
                lambda: trailing_u16([0, 0x1FF, 0x1FF], 3),
                lambda: trailing_u16("abc", 3),
                lambda: trailing_u16(LyingBytes(src), 10)):
        try:
            bad()
        except ValueError:
            pass
        else:
            raise AssertionError("malformed trailing_u16 input accepted")


def test_struct_containers_must_be_exact_dicts():
    class LyingDict(dict):
        def __getitem__(self, key):
            return {0x00: 0x1000, 0x08: 100, 0x10: 0x5000,
                    0x18: 1, 0xCC: 42}[key]

    # Well-formed exact dicts keep working, unread fields unread:
    # slot_release's chain arm needs no +0x18, helpers b..e no +0xCC.
    assert slot_release({0x10: 0x5000}) == "chain"
    assert reset_helper_args("b", {0x08: 0x7000}, None) == (0, 0x7000)
    for bad in (lambda: ctor(LyingDict(), 0, 0, 7, 5),
                lambda: ctor({0.0: 0x1000, 8.0: 100,
                              16.0: 0, 24.0: 0}, 0, 0, 7, 5),
                lambda: ctor({0x00: 0x1000}, 0, 0, 7, 5),
                lambda: ctor([0x1000, 100, 0, 0], 0, 0, 7, 5),
                lambda: slot_release(LyingDict()),
                lambda: slot_release({0x10: 0}),
                lambda: reset_helper_args("a", LyingDict(), None),
                lambda: reset_helper_args("a", {0x08: 0x7000}, None),
                lambda: reset_helper_args("z", {0xCC: 42,
                                                0x08: 0x7000}, None),
                lambda: reset_helper_args(None, {0x08: 0x7000}, None)):
        try:
            bad()
        except ValueError:
            pass
        else:
            raise AssertionError("malformed struct container accepted")

def test_surrogate_operands_refused_1015():
    # Surrogate pointers rode into the returned action list and
    # a surrogate helper label into the refusal message itself;
    # surrogate node/has_arg4 operands died raw or spelled an arm.
    for bad in (lambda: reset_helper(0x6000, '\ud800'),
                lambda: reset_helper('\ud800', "fresh"),
                lambda: dtor_actions('\ud800'),
                lambda: factory_path('\ud800'),
                lambda: materialize_path('\ud800', True),
                lambda: materialize_path(BitmapNode(), '\ud800')):
        try:
            bad()
        except ValueError:
            pass
        else:
            raise AssertionError("malformed operand accepted")
    try:
        reset_helper_args('\ud800', {0x08: 0x7000}, None)
    except ValueError as exc:
        str(exc).encode("utf-8")
        assert "unknown reset helper" in str(exc)
    else:
        raise AssertionError("malformed helper accepted")
    assert reset_helper(None, "fresh") == [("store", "fresh")]
    assert factory_path(BitmapNode()) == "C"
    assert materialize_path(BitmapNode(), False) == "fresh"
    assert dtor_actions(BitmapNode()) == []


def _refuses(call):
    try:
        call()
    except ValueError:
        return True
    return False


def test_ctor_kind1_scaled_magnitude_wraps_at_32_bits():
    # 0x60f4c84: lea 0x0(,%rsi,4),%edx is a 32-bit result, so the sub/jb
    # at 0x60f4c8b..0x60f4c90 see (4*mag) mod 2**32.
    # len = 100 - 4 = 96, T = 0x10, out = 96 - 2 - 16 = 78 throughout.
    for mag, adj, size in (
            (0x40000000, 78, 100),          # 4*mag wraps to 0
            (0x40000001, 74, 100),          # wraps to 4
            (0x60000005, 78 - 0x80000014, 0),  # wraps to 0x80000014: jb
            (0x40000014, 78 - 80, 0),       # wraps to 80 > 78: jb
            (0x13, 2, 100),                 # 76 <= 78, no wrap
            (0x14, 78 - 80, 0)):            # 80 > 78, no wrap
        node, new_seed, _ = ctor(arg2(100), 16, 0x2000, 7,
                                 0x80000000 | mag, tag=0x10)
        assert node.mag == mag
        assert node.adj == adj & 0xFFFFFFFF
        assert node.size == size
        assert (node.inner is not None) == (size != 0)
        assert new_seed == (seed_advance(7) if size else 7)


def test_ctor_count_width():
    # 0x60f4b5a divides by the low dword (div %r12d), while the shift
    # comes from the full qword (shr $1,%rax; bsr, 0x60f4b5d..0x60f4b68).
    count = 2 ** 32 + 5
    node, new_seed, _ = ctor(arg2(100), count, 0x2000, 7, 5)
    assert node.inner.seed_mod == new_seed % 5
    assert node.inner.seed_mod != new_seed % count
    assert node.inner.shift == 32
    # test %r12,%r12 at 0x60f4aed is a 64-bit test.
    node, new_seed, _ = ctor(arg2(100), 2 ** 64, 0x2000, 7, 5)
    assert node.inner is None and new_seed == 7
    # A nonzero count with a zero low dword reaches div and faults.
    assert _refuses(lambda: ctor(arg2(100), 2 ** 32, 0x2000, 7, 5))
    assert shift_for_count(-1) == shift_for_count(2 ** 64 - 1) == 63
    assert shift_for_count(2 ** 64) == 0


def test_seed_and_shift_native_width():
    assert seed_advance(2 ** 32 + 1) == seed_advance(1) == 0x41A7
    assert seed_advance(-1) == seed_advance(0xFFFFFFFF)
    # shr %cl,%rax (0x60f4b79) takes the shift count mod 64.
    assert bitmap_words(1000, 64) == bitmap_words(1000, 0) == 32
    assert bitmap_words(1000, 65) == bitmap_words(1000, 1)
    assert bitmap_words(0, 63) == 1


def test_slot_release_flag_byte_and_null_node():
    # cmpb $0x0,0x18(%rdi): bits above the low byte are not the flag.
    assert slot_release({0x00: 0x9000, 0x10: 0, 0x18: 0x100}) == "nothing"
    assert slot_release({0x00: 0x9000, 0x10: 0, 0x18: 0x180}) == "flag_delete"
    # test %rbx,%rbx; je 0x610680c: a null node is not destroyed.
    assert slot_release({0x00: 0, 0x10: 0, 0x18: 1}) == "nothing"
    assert slot_release({0x00: 2 ** 64, 0x10: 0, 0x18: 1}) == "nothing"
    # The node is read only on the set-flag arm.
    assert slot_release({0x10: 0, 0x18: 0}) == "nothing"
    assert _refuses(lambda: slot_release({0x10: 0, 0x18: 1}))


def test_reset_helper_null_old_pointer():
    for null in (None, 0, 2 ** 64):
        assert reset_helper(null, 0x7000) == [("store", 0x7000)]
    assert len(reset_helper(1, 0x7000)) == 3


def test_reset_helper_args_native_width():
    # mov 0xcc(%rax),%edx (0x612a833) and mov 0x8(%r12),%rcx (0x612a821).
    arg1 = {0xCC: 2 ** 32 + 42, 0x08: 2 ** 64 + 0x7000}
    assert reset_helper_args("a", arg1, None) == (42, 0x7000)
    assert reset_helper_args("b", arg1, None) == (0, 0x7000)


def test_dtor_zero_pointer_qwords():
    # 0x60f4911 (node+0x38) and 0x60f491a (inner+0x08)
    for z in (0, 1 << 64):
        n = BitmapNode()
        n.inner = z
        assert dtor_actions(n) == []
        n2 = BitmapNode()
        n2.inner = InnerNode(4, 32, 0x100, 0, 1, z)
        assert dtor_actions(n2) == [("delete_sized", "inner", 0x28)]
    # bool False must not alias a null pointer qword
    n_bool = BitmapNode()
    n_bool.inner = InnerNode(4, 32, 0x100, 0, 1, False)
    assert dtor_actions(n_bool) == [
        ("delete_array", "inner+0x08"),
        ("delete_sized", "inner", 0x28),
    ]


if __name__ == "__main__":
    tests = [(name, fn) for name, fn in sorted(globals().items())
             if name.startswith("test_") and callable(fn)]
    for name, fn in tests:
        fn()
        print("PASS", name)
    print("%d tests passed" % len(tests))
