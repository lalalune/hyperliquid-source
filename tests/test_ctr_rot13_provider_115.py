"""Tests for the node #115 CTR/ROT13 provider model
(tools/ctr_rot13_provider_115.py).

Expectations are grounded in the binary (work/hl-node-115.bin):
  * Factory 0x5ff6a00 (registry name "1://test") and factory 0x5ff6d60
    (registry name "CTR") both build a 0x38-byte
    _Sp_counted_ptr_inplace<ROT13BlockCipher> (vtable 0x64d0160,
    use/weak counts (1, 1), ROT13 cipher in place at +0x10 with
    block_size 32 at +0x30) and a 0x30-byte CTREncryptionProvider
    (vtable 0x64cffb0) holding an aliasing shared_ptr to that cipher.
  * The factory registers "ROT13BlockCipherOptions" with map 0x65052c0
    (one entry, "block_size"); the holder init 0x5ff6880 registers
    "Cipher" with map 0x6505280 (one entry, "cipher"); both entries are
    type 22, verification 1, flags 0x400, offset 0.
  * 0x5ff6d60 builds the ROT13 provider only when the spec ends with
    "://test"; otherwise the provider's cipher is null.
  * Replacing the out-slot provider destroys the old one: vtable slot 1
    is compared against the CTR deleting destructor 0x5ff30b0; a derived
    destructor is called instead of the inline steps.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from ctr_rot13_provider_115 import (  # noqa: E402
    CIPHER_GROUP_MAP,
    CIPHER_GROUP_NAME,
    DEFAULT_BLOCK_SIZE,
    DTOR_CTR,
    MAP_ENTRIES,
    PROVIDER_SIZE,
    REGISTRY,
    ROT13_GROUP_MAP,
    ROT13_GROUP_NAME,
    TEST_SUFFIX,
    VTABLE_CONFIG,
    VTABLE_CTR,
    VTABLE_INPLACE,
    VTABLE_ROT13,
    WRAPPER_SIZE,
    SharedPtr,
    build_rot13_wrapper,
    create_provider_1_test,
    create_provider_ctr,
    destroy_provider,
    init_provider,
    ends_with_test,
)
import ctr_rot13_provider_115 as _mod0515


class TestRegistry(unittest.TestCase):
    def test_names(self):
        self.assertEqual(REGISTRY["1://test"]["factory"], 0x5FF6A00)
        self.assertEqual(REGISTRY["CTR"]["factory"], 0x5FF6D60)
        self.assertEqual(REGISTRY["ROT13"]["factory"], 0x5FF7120)


class TestOneTestFactory(unittest.TestCase):
    def test_builds_rot13_provider(self):
        out = [None]
        provider = create_provider_1_test(out)
        self.assertIs(out[0], provider)
        self.assertEqual(provider.vtable, VTABLE_CTR)
        self.assertEqual(provider.size, PROVIDER_SIZE)
        self.assertFalse(provider.cipher.is_null())
        # Aliasing: the provider's cipher IS the in-place cipher.
        self.assertIs(provider.cipher.ptr, provider.wrapper.cipher)
        self.assertIs(provider.cipher.control, provider.wrapper)
        self.assertEqual(provider.wrapper.vtable, VTABLE_INPLACE)
        self.assertEqual(provider.wrapper.size, WRAPPER_SIZE)
        self.assertEqual(provider.wrapper.use_count, 1)
        self.assertEqual(provider.wrapper.weak_count, 1)
        self.assertEqual(provider.wrapper.cipher["vtable"], VTABLE_ROT13)
        self.assertEqual(provider.wrapper.cipher["block_size"],
                         DEFAULT_BLOCK_SIZE)

    def test_groups_registered(self):
        out = [None]
        provider = create_provider_1_test(out)
        self.assertEqual(provider.rot13_group["name"], ROT13_GROUP_NAME)
        self.assertEqual(provider.rot13_group["map"], ROT13_GROUP_MAP)
        self.assertEqual(provider.rot13_group["base_offset"], 0x30)
        cipher_groups = [g for g in provider.groups
                         if g["name"] == CIPHER_GROUP_NAME]
        self.assertEqual(len(cipher_groups), 1)
        self.assertEqual(cipher_groups[0]["map"], CIPHER_GROUP_MAP)
        self.assertEqual(cipher_groups[0]["base_offset"], 0x20)

    def test_map_entries(self):
        self.assertEqual(MAP_ENTRIES[ROT13_GROUP_MAP]["block_size"],
                         {"type": 22, "verification": 1, "flags": 0x400,
                          "offset": 0})
        self.assertEqual(MAP_ENTRIES[CIPHER_GROUP_MAP]["cipher"],
                         {"type": 22, "verification": 1, "flags": 0x400,
                          "offset": 0})


class TestCtrFactoryGate(unittest.TestCase):
    def test_suffix_gate(self):
        self.assertTrue(ends_with_test("CTR://test"))
        self.assertTrue(ends_with_test("://test"))
        self.assertFalse(ends_with_test("CTR"))
        self.assertFalse(ends_with_test("CTR://testx"))
        self.assertFalse(ends_with_test("CTR://tes"))
        self.assertFalse(ends_with_test(""))

    def test_test_spec_builds_rot13_provider(self):
        out = [None]
        provider = create_provider_ctr("CTR://test", out)
        self.assertFalse(provider.cipher.is_null())
        self.assertEqual(provider.wrapper.cipher["block_size"], 32)

    def test_other_spec_builds_empty_holder(self):
        for spec in ("CTR", "CTR://prod", "CTR://testx", ""):
            out = [None]
            provider = create_provider_ctr(spec, out)
            self.assertTrue(provider.cipher.is_null(), spec)
            self.assertEqual(provider.vtable, VTABLE_CTR)
            self.assertEqual(provider.size, PROVIDER_SIZE)
            # The empty holder still carries the Cipher group.
            self.assertEqual(
                [g["name"] for g in provider.groups], [CIPHER_GROUP_NAME])


class TestDestroyProvider(unittest.TestCase):
    def test_replace_destroys_old_inline(self):
        out = [None]
        first = create_provider_1_test(out)
        second = create_provider_ctr("CTR://test", out)
        self.assertIs(out[0], second)
        self.assertTrue(first.destroyed)
        self.assertEqual(first.destroy_trace, [
            ("vtable_reset", VTABLE_CTR),
            ("release_cipher_shared_ptr", True),
            ("vtable_reset", VTABLE_CONFIG),
            ("destroy_group", CIPHER_GROUP_NAME),
            ("free_object", PROVIDER_SIZE),
        ])
        # The old wrapper's control died with its last reference.
        self.assertTrue(first.wrapper.destroyed)
        self.assertEqual(first.wrapper.use_count, 0)
        self.assertEqual(first.wrapper.weak_count, 0)
        self.assertEqual(first.vtable, VTABLE_CONFIG)

    def test_release_fast_and_cold_weak_count_paths(self):
        # 0x5d350c0 fast path (use==1, weak==1): movq $0x0,0x8(%rdi) zeroes
        # BOTH use_count and weak_count, disposes cipher, and destroys control.
        wrapper, _ = build_rot13_wrapper()
        sp = SharedPtr(wrapper.cipher, wrapper)
        self.assertTrue(sp.release())
        self.assertEqual((wrapper.use_count, wrapper.weak_count), (0, 0))
        self.assertIsNone(wrapper.cipher)
        self.assertTrue(wrapper.destroyed)
        # 0x5d350c0 slow path -> 0x5d35070 (use==1, weak==2): disposes cipher
        # and decrements weak_count to 1, leaving control alive until weak==0.
        wrapper2, _ = build_rot13_wrapper()
        wrapper2.weak_count = 2
        sp2 = SharedPtr(wrapper2.cipher, wrapper2)
        self.assertFalse(sp2.release())
        self.assertEqual((wrapper2.use_count, wrapper2.weak_count), (0, 1))
        self.assertIsNone(wrapper2.cipher)
        self.assertFalse(wrapper2.destroyed)

    def test_release_slow_path_reloads_weak_after_dispose(self):
        # 0x5d350c0 slow path tail-jumps to 0x5d35070, which calls _M_dispose()
        # BEFORE loading/decrementing weak_count at 0xc(%rbx).
        class SelfWeakDrop:
            def __init__(self):
                self.use_count = 1
                self.weak_count = 2
                self.disposed = False
                self.destroyed = False

            def dispose(self):
                self.disposed = True
                self.weak_count -= 1

            def destroy(self):
                self.destroyed = True

        c1 = SelfWeakDrop()
        self.assertTrue(SharedPtr(object(), c1).release())
        self.assertTrue(c1.disposed and c1.destroyed)
        self.assertEqual((c1.use_count, c1.weak_count), (0, 0))

        class SelfWeakAdd:
            def __init__(self):
                self.use_count = 1
                self.weak_count = 2
                self.destroyed = False

            def dispose(self):
                self.weak_count += 1

            def destroy(self):
                self.destroyed = True

        c2 = SelfWeakAdd()
        self.assertFalse(SharedPtr(object(), c2).release())
        self.assertFalse(c2.destroyed)
        self.assertEqual((c2.use_count, c2.weak_count), (0, 2))

    def test_destroy_empty_holder_skips_null_control_release(self):
        # At 0x5ff6b6f / 0x5ff6eb9 / 0x5ff6fc6 / 0x5ff30cd, test %rdi,%rdi; je
        # skips 0x5d350c0 when +0x28 control is null (empty CTR holder).
        out = [None]
        empty = create_provider_ctr("CTR", out)
        trace = destroy_provider(empty)
        self.assertEqual(trace, [
            ("vtable_reset", VTABLE_CTR),
            ("vtable_reset", VTABLE_CONFIG),
            ("destroy_group", CIPHER_GROUP_NAME),
            ("free_object", PROVIDER_SIZE),
        ])
        self.assertEqual(empty.vtable, VTABLE_CONFIG)

    def test_factory_destroys_old_provider_before_releasing_own_ref(self):
        # In 0x5ff6a00 (0x5ff6b35..0x5ff6bf7) and 0x5ff6d60 (0x5ff6e7f..0x5ff6f3f),
        # old-provider destruction runs while the new wrapper's use_count is still 2;
        # the factory releases its local shared_ptr (2 -> 1) only afterwards.
        observed_use = []
        out = [None]
        old = create_provider_ctr("CTR", out)

        class SpyControl:
            def __init__(self):
                self.use_count = 1
                self.weak_count = 1

            def dispose(self):
                observed_use.append(out[0].wrapper.use_count)

            def destroy(self):
                pass

        old.cipher = SharedPtr(object(), SpyControl())
        new_provider = create_provider_1_test(out)
        self.assertEqual(observed_use, [2])
        self.assertEqual(new_provider.wrapper.use_count, 1)

    def test_replace_with_null_old_is_a_noop(self):
        out = [None]
        provider = create_provider_1_test(out)
        self.assertFalse(provider.destroyed)

    def test_derived_dtor_called_instead(self):
        out = [None]
        provider = create_provider_1_test(out)
        provider.deleting_dtor = 0x5FF1234
        trace = destroy_provider(provider)
        self.assertEqual(trace, [("call_derived_dtor", 0x5FF1234)])
        self.assertTrue(provider.destroyed)
        # The inline steps did not run: groups still present.
        self.assertEqual(len(provider.groups), 1)

    def test_destroy_none_is_empty(self):
        self.assertEqual(destroy_provider(None), [])

    def test_base_dtor_constant(self):
        self.assertEqual(DTOR_CTR, 0x5FF30B0)
        self.assertEqual(TEST_SUFFIX, "://test")


class TestNativeWidthExactness(unittest.TestCase):
    def test_bool_float_spellings_refuse(self):
        wrapper, _group = build_rot13_wrapper()
        wrapper.use_count = True
        with self.assertRaises(ValueError):
            SharedPtr(wrapper.cipher, wrapper).copy()
        self.assertIs(wrapper.use_count, True)
        with self.assertRaises(ValueError):
            SharedPtr(wrapper.cipher, wrapper).release()
        for make in (lambda: build_rot13_wrapper(True),
                     lambda: build_rot13_wrapper(32.0),
                     lambda: ends_with_test(b"1://test")):
            with self.assertRaises(ValueError):
                make()

    def test_float_dtor_does_not_alias_base(self):
        provider = init_provider(SharedPtr(None, None))
        provider.deleting_dtor = float(DTOR_CTR)
        with self.assertRaises(ValueError):
            destroy_provider(provider)
        self.assertFalse(provider.destroyed)

    def test_weak_count_exact_and_dtor_read_not_stored(self):
        wrapper, _group = build_rot13_wrapper()
        wrapper.weak_count = True
        with self.assertRaises(ValueError):
            SharedPtr(wrapper.cipher, wrapper).copy()
        self.assertEqual(wrapper.use_count, 1)
        self.assertIs(wrapper.weak_count, True)
        with self.assertRaises(ValueError):
            SharedPtr(wrapper.cipher, wrapper).release()
        wrapper.weak_count = (1 << 32) + 1
        SharedPtr(wrapper.cipher, wrapper).copy()
        self.assertEqual(wrapper.weak_count, 1)
        provider = init_provider(SharedPtr(None, None))
        wide = (1 << 64) | DTOR_CTR
        provider.deleting_dtor = wide
        destroy_provider(provider)
        self.assertEqual(provider.deleting_dtor, wide)


class TestExactSpecText(unittest.TestCase):
    def test_str_subclass_cannot_spell_the_gate(self):
        class AlwaysTest(str):
            def endswith(self, suffix):
                return True

        class NeverTest(str):
            def endswith(self, suffix):
                return False

        for spec in (AlwaysTest("CTR"), NeverTest("CTR://test")):
            with self.assertRaises(ValueError):
                ends_with_test(spec)
            out = [None]
            with self.assertRaises(ValueError):
                create_provider_ctr(spec, out)
            # Refused before any provider is built or stored.
            self.assertEqual(out, [None])
        # Plain specs keep the binary gate exactly.
        self.assertTrue(ends_with_test("CTR://test"))
        self.assertFalse(ends_with_test("CTR"))


    def test_group_entries_deep_copied_and_out_slot_validated(self):
        slot = [None]
        p = create_provider_1_test(slot)
        p.groups[0]["entries"]["cipher"]["type"] = 999
        p.rot13_group["entries"]["block_size"]["type"] = 888
        self.assertEqual(MAP_ENTRIES[CIPHER_GROUP_MAP]["cipher"]["type"], 22)
        self.assertEqual(MAP_ENTRIES[ROT13_GROUP_MAP]["block_size"]["type"], 22)
        class EvilList(list):
            pass
        with self.assertRaises(ValueError):
            create_provider_1_test(EvilList([None]))
        with self.assertRaises(ValueError):
            create_provider_1_test([])



class PinnedConstants0515Test(unittest.TestCase):
    def test_pinned_constants_refused_0515(self):
        # TEST_SUFFIX="" made ends_with_test("CTR") true,
        # building the ROT13 provider for a plain spec;
        # VTABLE_CTR/PROVIDER_SIZE rebound spelled
        # another provider vptr/free size, DTOR_CTR
        # rebound ran the inline destroy as a derived
        # destructor (or vice versa), MAP_ENTRIES
        # mutated in place registered other option
        # flags, and REGISTRY rebound spelled another
        # factory. The dicts could be mutated in place
        # and the names rebound or deleted unchecked.
        names = ('DEFAULT_BLOCK_SIZE', 'TEST_SUFFIX',
                 'ROT13_GROUP_NAME', 'ROT13_GROUP_MAP',
                 'CIPHER_GROUP_NAME', 'CIPHER_GROUP_MAP',
                 'WRAPPER_SIZE', 'PROVIDER_SIZE',
                 'VTABLE_INPLACE', 'VTABLE_CTR',
                 'VTABLE_CONFIG', 'VTABLE_ROT13', 'DTOR_CTR',
                 'MAP_ENTRIES', 'REGISTRY')
        saved = {name: getattr(_mod0515, name) for name in names}
        try:
            for field in names:
                setattr(_mod0515, field, 0)
                try:
                    with self.assertRaisesRegex(
                            ValueError, "not the pinned value"):
                        ends_with_test("CTR://test")
                finally:
                    setattr(_mod0515, field, saved[field])
            _mod0515.MAP_ENTRIES[0x65052C0]["block_size"]["flags"] = 0
            try:
                with self.assertRaisesRegex(
                        ValueError, "not the pinned value"):
                    build_rot13_wrapper()
            finally:
                _mod0515.MAP_ENTRIES[0x65052C0]["block_size"]["flags"] = 0x400
            out = [None]
            _mod0515.TEST_SUFFIX = ""
            try:
                with self.assertRaisesRegex(
                        ValueError, "not the pinned value"):
                    create_provider_ctr("CTR", out)
            finally:
                _mod0515.TEST_SUFFIX = saved['TEST_SUFFIX']
            self.assertEqual(out, [None])
            del _mod0515.TEST_SUFFIX
            with self.assertRaisesRegex(
                    ValueError, "not the pinned value"):
                ends_with_test("CTR")
        finally:
            for name, value in saved.items():
                setattr(_mod0515, name, value)
        self.assertTrue(ends_with_test("CTR://test"))
        self.assertFalse(ends_with_test("CTR"))
        out = [None]
        provider = create_provider_ctr("CTR", out)
        self.assertTrue(provider.cipher.is_null())
        self.assertEqual(provider.vtable, VTABLE_CTR)
        self.assertEqual(provider.size, PROVIDER_SIZE)


if __name__ == "__main__":
    unittest.main()
