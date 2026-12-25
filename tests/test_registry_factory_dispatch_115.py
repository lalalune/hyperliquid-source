"""Tests for the registry factory dispatch model (node #115).

Bound to work/hl-node-115.bin
(sha256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))

from registry_factory_dispatch_115 import (
    CTRL_TYPEINFO,
    CTRL_VTABLE,
    CTRL_VTABLE_SLOTS,
    DEFAULT_INVOKERS,
    DISPATCH,
    DISPATCHER,
    K_INVALID_ARGUMENT,
    K_NOT_SUPPORTED,
    K_OK,
    LOOKUP,
    MANAGER_TYPEINFO,
    STATUS_CTOR,
    TWIN_DISPATCH,
    TWIN_DISPATCHER,
    TWIN_LOOKUP,
    TYPE_BLOCK_CIPHER,
    TYPE_ENCRYPTION_PROVIDER,
    ControlBlock,
    FactoryEntry,
    FactoryRecord,
    ObjectLibrary,
    ObjectRegistry,
    SharedSlot,
    Status,
    dispatch,
    encryption_library,
    lookup,
    manager_op,
    null_creator,
    pattern_matches,
    status_message,
    unguarded_creator,
)


def registry_with_encryption(parent=None):
    reg = ObjectRegistry(parent=parent)
    reg.add_library(encryption_library())
    return reg


class TestStatusMessage(unittest.TestCase):
    def test_join_with_name(self):
        self.assertEqual(
            status_message("Could not load BlockCipher", "ROT13"),
            "Could not load BlockCipher: ROT13")

    def test_join_unguarded_keeps_trailing_space(self):
        self.assertEqual(
            status_message(
                "Cannot make a shared BlockCipher from unguarded one ",
                "ROT13"),
            "Cannot make a shared BlockCipher from unguarded one : ROT13")

    def test_empty_second_message(self):
        self.assertEqual(status_message("Could not load BlockCipher", ""),
                         "Could not load BlockCipher")

    def test_codes(self):
        self.assertEqual((K_OK, K_NOT_SUPPORTED, K_INVALID_ARGUMENT),
                         (0, 3, 4))


class TestPatternMatches(unittest.TestCase):
    def test_ctr_plain_and_test_suffix(self):
        self.assertTrue(pattern_matches("CTR", [("://test", 2)], "CTR"))
        self.assertTrue(
            pattern_matches("CTR", [("://test", 2)], "CTR://test"))

    def test_ctr_rejects_other_tails(self):
        self.assertFalse(
            pattern_matches("CTR", [("://test", 2)], "CTR://other"))
        self.assertFalse(pattern_matches("CTR", [("://test", 2)], "CTRX"))
        self.assertFalse(pattern_matches("CTR", [("://test", 2)], "CT"))

    def test_exact_only_entry(self):
        self.assertTrue(pattern_matches("1://test", [], "1://test"))
        self.assertFalse(pattern_matches("1://test", [], "1://testX"))
        self.assertFalse(pattern_matches("1://test", [], "1://tes"))

    def test_rot13_digits_only(self):
        self.assertTrue(pattern_matches("ROT13", [(":", 3)], "ROT13"))
        self.assertTrue(pattern_matches("ROT13", [(":", 3)], "ROT13:32"))
        self.assertFalse(pattern_matches("ROT13", [(":", 3)], "ROT13:abc"))
        # ASCII digits only: isdigit() accepts non-ASCII digits.
        self.assertFalse(pattern_matches("ROT13", [(":", 3)], "ROT13:\uff14\uff12"))
        self.assertFalse(pattern_matches("ROT13", [(":", 3)], "ROT13:"))
        self.assertFalse(pattern_matches("ROT13", [(":", 3)], "ROT13X"))

    def test_rot13_optional_minus(self):
        # 0x61f85cc cmpb $0x2d,(%rcx,%rbx,1): one leading '-' is
        # skipped; 0x61f8619/0x61f861b then need at least one digit.
        rot13 = ("ROT13", [(":", 3)])
        self.assertTrue(pattern_matches(*rot13, "ROT13:-5"))
        self.assertFalse(pattern_matches(*rot13, "ROT13:-"))
        self.assertFalse(pattern_matches(*rot13, "ROT13:--5"))
        self.assertEqual(
            lookup(registry_with_encryption(), "ROT13:-5").invoker, 0x5FF7120)

    def test_every_element_is_required(self):
        # 0x61f852e/0x61f8534: one failed element fails the match.
        elements = [("a", 2), ("b", 2)]
        self.assertTrue(pattern_matches("X", elements, "X"))
        self.assertTrue(pattern_matches("X", elements, "Xab"))
        self.assertFalse(pattern_matches("X", elements, "Xa"))
        # 0x61f84f6: a mode-3 element validates the digits up to the
        # next separator, found from one past the start (0x61f82af).
        elements = [(":", 3), (":", 3)]
        self.assertTrue(pattern_matches("X", elements, "X:1:-2"))
        self.assertFalse(pattern_matches("X", elements, "X:1"))
        self.assertFalse(pattern_matches("X", elements, "X::2"))

    def test_other_tail_modes(self):
        # 0x61f8598..0x61f85be (modes 0 and 1), 0x61f8623 (mode 4).
        for mode, tail, want in (
                (0, "", True), (0, "zz", True), (1, "", False),
                (1, "z", True), (4, "-1.5", True), (4, "1.5.2", False),
                (4, ".", False)):
            self.assertIs(
                pattern_matches("X", [(":", mode)], "X:" + tail), want,
                (mode, tail))


class TestLookup(unittest.TestCase):
    def test_hit_rot13(self):
        rec = lookup(registry_with_encryption(), "ROT13")
        self.assertEqual(rec, FactoryRecord(0x5FEFAB0, 0x5FF7120))

    def test_hit_ctr_variants(self):
        reg = registry_with_encryption()
        self.assertEqual(lookup(reg, "CTR").invoker, 0x5FF6D60)
        self.assertEqual(lookup(reg, "CTR://test").invoker, 0x5FF6D60)
        self.assertEqual(lookup(reg, "1://test").invoker, 0x5FF6A00)

    def test_miss(self):
        self.assertIsNone(lookup(registry_with_encryption(), "AES"))
        self.assertIsNone(lookup(registry_with_encryption(), "CTR://x"))

    def test_parent_recursion(self):
        parent = registry_with_encryption()
        child = ObjectRegistry(parent=parent)
        self.assertEqual(lookup(child, "ROT13").invoker, 0x5FF7120)

    def test_no_parent_miss_is_none(self):
        self.assertIsNone(lookup(ObjectRegistry(), "ROT13"))

    def test_clone_is_a_copy(self):
        reg = registry_with_encryption()
        rec = lookup(reg, "ROT13")
        lib = reg.libraries[0]
        entry = lib.entries[TYPE_BLOCK_CIPHER][2]
        self.assertIsNot(rec, entry.record)
        self.assertEqual(rec, entry.record)

    def test_null_manager_match_steps_to_next_library(self):
        # 0x5ff9db3..0x5ff9dba: a null manager skips the clone, so
        # 0x5ff9de1 sees an empty record and 0x5ff9def moves to the
        # next library; later candidates of this one are not tried.
        for null in (None, 0, 1 << 64):
            library = ObjectLibrary("empty")
            library.entries[TYPE_BLOCK_CIPHER] = [
                FactoryEntry("ROT13", [], 0x1111, null),
                FactoryEntry("ROT13", [], 0x2222, 0x5FEFAB0),
            ]
            reg = ObjectRegistry()
            reg.add_library(library)
            self.assertIsNone(lookup(reg, "ROT13"))
            status, _ = dispatch(reg, "ROT13", SharedSlot(), {})
            self.assertEqual(status.code, K_NOT_SUPPORTED)
            child = ObjectRegistry(parent=registry_with_encryption())
            child.add_library(library)
            self.assertEqual(lookup(child, "ROT13").invoker, 0x5FF7120)
            reg = registry_with_encryption()
            reg.add_library(library)  # walked before "encryption"
            self.assertEqual(lookup(reg, "ROT13").invoker, 0x5FF7120)

    def test_first_match_wins_in_registration_order(self):
        # "CTR://test" matches the CTR entry first; the 1://test entry
        # is only reached for its exact name.
        reg = registry_with_encryption()
        self.assertEqual(lookup(reg, "CTR://test").invoker, 0x5FF6D60)


class TestManagerOps(unittest.TestCase):
    def test_op0_stores_typeinfo(self):
        for manager, typeinfo in MANAGER_TYPEINFO.items():
            dest = [None]
            self.assertEqual(manager_op(manager, dest, [None], 0), 0)
            self.assertEqual(dest[0], typeinfo)

    def test_op1_clones_functor(self):
        dest = [None]
        self.assertEqual(
            manager_op(0x5FEFA50, dest, [0x5FF6D60], 1), 0)
        self.assertEqual(dest[0], 0x5FF6D60)

    def test_op2_and_op3_are_noops(self):
        dest = ["untouched"]
        self.assertEqual(manager_op(0x5FEFA50, dest, [1], 2), 0)
        self.assertEqual(manager_op(0x5FEFA50, dest, [1], 3), 0)
        self.assertEqual(dest, ["untouched"])


class TestDispatch(unittest.TestCase):
    def test_success_rot13(self):
        slot = SharedSlot()
        status, _ = dispatch(registry_with_encryption(), "ROT13", slot,
                             DEFAULT_INVOKERS)
        self.assertEqual(status, Status(K_OK))
        self.assertEqual(slot.object, ("ROT13BlockCipher", 32))
        self.assertIsInstance(slot.control, ControlBlock)
        self.assertEqual(slot.control.vtable, CTRL_VTABLE)
        self.assertEqual((slot.control.use_count, slot.control.weak_count),
                         (1, 1))
        self.assertEqual(slot.control.object, ("ROT13BlockCipher", 32))

    def test_success_ctr(self):
        slot = SharedSlot()
        status, _ = dispatch(registry_with_encryption(), "CTR", slot,
                             DEFAULT_INVOKERS)
        self.assertEqual(status, Status(K_OK))
        self.assertEqual(slot.object, ("CTREncryptionProvider", "CTR"))

    def test_miss_is_not_supported(self):
        slot = SharedSlot()
        status, _ = dispatch(registry_with_encryption(), "AES", slot,
                             DEFAULT_INVOKERS)
        self.assertEqual(
            status,
            Status(K_NOT_SUPPORTED, "Could not load BlockCipher: AES"))
        self.assertIsNone(slot.object)

    def test_factory_null_is_invalid_argument(self):
        reg = registry_with_encryption()
        invokers = dict(DEFAULT_INVOKERS)
        invokers[0x5FF7120] = null_creator
        slot = SharedSlot()
        status, _ = dispatch(reg, "ROT13", slot, invokers)
        self.assertEqual(
            status,
            Status(K_INVALID_ARGUMENT, "Could not load BlockCipher: ROT13"))
        self.assertIsNone(slot.object)

    def test_unguarded_return_is_invalid_argument(self):
        reg = registry_with_encryption()
        invokers = dict(DEFAULT_INVOKERS)
        invokers[0x5FF7120] = unguarded_creator
        slot = SharedSlot()
        status, _ = dispatch(reg, "ROT13", slot, invokers)
        self.assertEqual(
            status,
            Status(K_INVALID_ARGUMENT,
                   "Cannot make a shared BlockCipher from unguarded one "
                   ": ROT13"))
        self.assertIsNone(slot.object)

    def test_success_replaces_old_cipher(self):
        slot = SharedSlot()
        dispatch(registry_with_encryption(), "ROT13", slot,
                 DEFAULT_INVOKERS)
        old_control = slot.control
        status, _ = dispatch(registry_with_encryption(), "CTR", slot,
                             DEFAULT_INVOKERS)
        self.assertEqual(status, Status(K_OK))
        self.assertEqual(slot.object, ("CTREncryptionProvider", "CTR"))
        self.assertIsNot(slot.control, old_control)
        # The replaced cipher's only reference was this slot, so the
        # assignment releases its control block completely.
        self.assertEqual((old_control.use_count, old_control.weak_count),
                         (0, 0))
        self.assertTrue(old_control.disposed)
        self.assertTrue(old_control.destroyed)

    def test_store_releases_shared_old_control_once(self):
        slot = SharedSlot()
        dispatch(registry_with_encryption(), "ROT13", slot,
                 DEFAULT_INVOKERS)
        old_control = slot.control
        old_control.use_count = 2  # another slot shares the cipher
        dispatch(registry_with_encryption(), "CTR", slot,
                 DEFAULT_INVOKERS)
        self.assertEqual((old_control.use_count, old_control.weak_count),
                         (1, 1))
        self.assertFalse(old_control.disposed)

    def test_release_empties_slot_and_drops_counts(self):
        slot = SharedSlot()
        dispatch(registry_with_encryption(), "ROT13", slot,
                 DEFAULT_INVOKERS)
        control = slot.control
        self.assertIs(slot.release(), control)
        self.assertIsNone(slot.object)
        self.assertIsNone(slot.control)
        self.assertEqual((control.use_count, control.weak_count), (0, 0))
        # Releasing an already-empty slot is a no-op.
        self.assertIsNone(slot.release())
        self.assertEqual((control.use_count, control.weak_count), (0, 0))

    def test_store_same_control_keeps_counts(self):
        slot = SharedSlot()
        dispatch(registry_with_encryption(), "ROT13", slot,
                 DEFAULT_INVOKERS)
        control = slot.control
        slot.store(slot.object, control)
        self.assertEqual((control.use_count, control.weak_count), (1, 1))
        self.assertFalse(control.disposed)


class TestControlBlock(unittest.TestCase):
    def test_vtable_and_typeinfo(self):
        self.assertEqual(CTRL_VTABLE, 0x64D0198)
        self.assertEqual(
            CTRL_TYPEINFO,
            "St15_Sp_counted_ptrIPN7rocksdb11BlockCipherE"
            "LN9__gnu_cxx12_Lock_policyE2EE")

    def test_five_slots(self):
        self.assertEqual(
            CTRL_VTABLE_SLOTS,
            [0x5FEFB50, 0x5FEFCE0, 0x5FEFC20, 0x5FEFCF0, 0x5FEFC40])


class TestIdentities(unittest.TestCase):
    def test_addresses(self):
        self.assertEqual((DISPATCH, LOOKUP), (0x5FF9FE0, 0x5FF9C60))
        self.assertEqual((TWIN_DISPATCH, TWIN_LOOKUP),
                         (0x5FFB250, 0x5FFAEB0))
        self.assertEqual((DISPATCHER, TWIN_DISPATCHER),
                         (0x5FFA710, 0x5FFBA10))
        self.assertEqual(STATUS_CTOR, 0x61CF670)

    def test_type_names(self):
        self.assertEqual(TYPE_BLOCK_CIPHER, "BlockCipher")
        self.assertEqual(len(TYPE_BLOCK_CIPHER), 11)
        self.assertEqual(TYPE_ENCRYPTION_PROVIDER, "EncryptionProvider")
        self.assertEqual(len(TYPE_ENCRYPTION_PROVIDER), 18)


class DeletedModelledFieldsTest(unittest.TestCase):
    """A field deleted after construction refuses with ValueError
    on every read path, not a raw AttributeError."""

    def assertDeletedRefuses(self, obj, field, fn):
        delattr(obj, field)
        with self.assertRaises(ValueError):
            fn()

    def test_status_and_record(self):
        for field in ("code", "message"):
            status = Status(1, "x")
            self.assertDeletedRefuses(
                status, field, lambda: status == Status(1, "x"))
            status = Status(1, "x")
            self.assertDeletedRefuses(status, field, lambda: repr(status))
        for field in ("manager", "invoker", "functor"):
            record = FactoryRecord(0x5FEFA50, 0x5FF6D60)
            self.assertDeletedRefuses(record, field, record.clone)
            record = FactoryRecord(0x5FEFA50, 0x5FF6D60)
            self.assertDeletedRefuses(
                record, field,
                lambda: record == FactoryRecord(0x5FEFA50, 0x5FF6D60))

    def test_slot_and_control(self):
        slot = SharedSlot()
        self.assertDeletedRefuses(slot, "control", slot.release)
        slot = SharedSlot()
        self.assertDeletedRefuses(
            slot, "control", lambda: slot.store("o", ControlBlock("o")))
        for field in ("vtable", "use_count", "weak_count", "object"):
            control = ControlBlock("o")
            self.assertDeletedRefuses(control, field, lambda: repr(control))
        for field in ("use_count", "weak_count"):
            slot = SharedSlot()
            control = ControlBlock("o")
            slot.store("o", control)
            self.assertDeletedRefuses(control, field, slot.release)

    def test_registry_walk(self):
        registry = ObjectRegistry()
        self.assertDeletedRefuses(
            registry, "libraries", lambda: lookup(registry, "ROT13:32"))
        registry = ObjectRegistry()
        registry.add_library(encryption_library())
        self.assertDeletedRefuses(
            registry, "parent", lambda: lookup(registry, "NOPE"))
        library = encryption_library()
        self.assertDeletedRefuses(
            library, "entries", lambda: library.map_get(TYPE_BLOCK_CIPHER))
        for field in ("pattern", "elements"):
            entry = encryption_library().entries[TYPE_BLOCK_CIPHER][2]
            self.assertDeletedRefuses(
                entry, field, lambda: entry.matches("ROT13:32"))
        entry = encryption_library().entries[TYPE_BLOCK_CIPHER][2]
        library = ObjectLibrary("encryption")
        library.entries[TYPE_BLOCK_CIPHER] = [entry]
        registry = ObjectRegistry()
        registry.add_library(library)
        self.assertDeletedRefuses(
            entry, "record", lambda: lookup(registry, "ROT13:32"))
        registry = ObjectRegistry()
        self.assertDeletedRefuses(
            registry, "libraries",
            lambda: registry.add_library(encryption_library()))


class RespelledStoredFieldKeysTest(unittest.TestCase):
    """A str-subclass key hash-equal to a field name is not
    that field: respelled read fields refuse like deleted
    ones, while fields never read stay unread."""

    class Resp(str):
        pass

    def assertRespelledRefuses(self, obj, field, fn):
        obj.__dict__[self.Resp(field)] = obj.__dict__.pop(field)
        with self.assertRaises(ValueError):
            fn()

    def test_status_and_record(self):
        for field in ("code", "message"):
            status = Status(1, "x")
            self.assertRespelledRefuses(
                status, field, lambda: status == Status(1, "x"))
            status = Status(1, "x")
            self.assertRespelledRefuses(
                status, field, lambda: repr(status))
        for field in ("manager", "invoker", "functor"):
            record = FactoryRecord(0x5FEFA50, 0x5FF6D60)
            self.assertRespelledRefuses(record, field, record.clone)
            record = FactoryRecord(0x5FEFA50, 0x5FF6D60)
            self.assertRespelledRefuses(
                record, field,
                lambda: record == FactoryRecord(0x5FEFA50, 0x5FF6D60))

    def test_slot_and_control(self):
        slot = SharedSlot()
        self.assertRespelledRefuses(slot, "control", slot.release)
        slot = SharedSlot()
        self.assertRespelledRefuses(
            slot, "control", lambda: slot.store("o", ControlBlock("o")))
        for field in ("vtable", "use_count", "weak_count", "object"):
            control = ControlBlock("o")
            self.assertRespelledRefuses(
                control, field, lambda: repr(control))
        for field in ("use_count", "weak_count"):
            slot = SharedSlot()
            control = ControlBlock("o")
            slot.store("o", control)
            self.assertRespelledRefuses(control, field, slot.release)

    def test_registry_walk(self):
        registry = ObjectRegistry()
        self.assertRespelledRefuses(
            registry, "libraries", lambda: lookup(registry, "ROT13:32"))
        registry = ObjectRegistry()
        registry.add_library(encryption_library())
        self.assertRespelledRefuses(
            registry, "parent", lambda: lookup(registry, "NOPE"))
        library = encryption_library()
        self.assertRespelledRefuses(
            library, "entries", lambda: library.map_get(TYPE_BLOCK_CIPHER))
        for field in ("pattern", "elements"):
            entry = encryption_library().entries[TYPE_BLOCK_CIPHER][2]
            self.assertRespelledRefuses(
                entry, field, lambda: entry.matches("ROT13:32"))
        entry = encryption_library().entries[TYPE_BLOCK_CIPHER][2]
        library = ObjectLibrary("encryption")
        library.entries[TYPE_BLOCK_CIPHER] = [entry]
        registry = ObjectRegistry()
        registry.add_library(library)
        self.assertRespelledRefuses(
            entry, "record", lambda: lookup(registry, "ROT13:32"))
        registry = ObjectRegistry()
        self.assertRespelledRefuses(
            registry, "libraries",
            lambda: registry.add_library(encryption_library()))

    def test_unread_fields_stay_unread(self):
        library = encryption_library()
        library.__dict__[self.Resp("name")] = \
            library.__dict__.pop("name")
        self.assertIsNotNone(library.map_get(TYPE_BLOCK_CIPHER))
        slot = SharedSlot()
        slot.__dict__[self.Resp("object")] = \
            slot.__dict__.pop("object")
        self.assertIsNone(slot.release())




class TestReleaseControl0x5d350c0(unittest.TestCase):
    def test_fast_path_1_1_zeroes_counts_before_dispose(self):
        seen = []
        cb = ControlBlock("p")
        cb.on_dispose = lambda c: seen.append((c.use_count, c.weak_count))
        slot = SharedSlot()
        slot.store("p", cb)
        slot.release()
        self.assertEqual(seen, [(0, 0)])
        self.assertTrue(cb.disposed and cb.destroyed)

    def test_dword_wrap_use_count(self):
        cb = ControlBlock("p")
        cb.use_count = (1 << 32) + 2
        cb.weak_count = 1
        slot = SharedSlot()
        slot.store("p", cb)
        slot.release()
        self.assertEqual(cb.use_count, 1)
        self.assertFalse(cb.disposed)

    def test_post_dispose_weak_count_reload(self):
        cb = ControlBlock("p")
        cb.use_count = 1
        cb.weak_count = 2
        cb.on_dispose = lambda c: setattr(c, "weak_count", c.weak_count - 1)
        slot = SharedSlot()
        slot.store("p", cb)
        slot.release()
        self.assertEqual((cb.use_count, cb.weak_count), (0, 0))
        self.assertTrue(cb.disposed and cb.destroyed)


    def test_zero_pointer_qwords_treated_as_null(self):
        # 0x5ff9e0f / 0x5ffa08e / 0x5ffa0f4 / 0x5ffa146 / 0x5ffa178:
        # 64-bit zero pointer qwords (0 and 1<<64) act as null pointers.
        for null_ptr in (0, 1 << 64):
            slot = SharedSlot()
            slot.control = null_ptr
            self.assertEqual(slot.release(), null_ptr)
            slot.control = null_ptr
            cb = ControlBlock("c")
            self.assertEqual(slot.store("c", cb), null_ptr)

            reg = ObjectRegistry(parent=null_ptr)
            self.assertIsNone(lookup(reg, "ROT13"))

            def zero_raw_creator(record, name, raw_slot, message_slot, _np=null_ptr):
                raw_slot[0] = _np
                return _np

            st, _ = dispatch(registry_with_encryption(), "ROT13", SharedSlot(),
                             {k: zero_raw_creator for k in DEFAULT_INVOKERS})
            self.assertEqual(st.code, K_INVALID_ARGUMENT)
            self.assertIn("Could not load BlockCipher", st.message)

            def zero_slot_creator(record, name, raw_slot, message_slot, _np=null_ptr):
                raw_slot[0] = _np
                return ("OrphanCipher", name)

            st2, _ = dispatch(registry_with_encryption(), "ROT13", SharedSlot(),
                              {k: zero_slot_creator for k in DEFAULT_INVOKERS})
            self.assertEqual(st2.code, K_INVALID_ARGUMENT)
            self.assertIn("Cannot make a shared BlockCipher from unguarded one ", st2.message)


if __name__ == "__main__":
    unittest.main()
