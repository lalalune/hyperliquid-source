"""Tests for the FilterPolicy registry factory dispatch model (node #115).

Bound to work/hl-node-115.bin
(sha256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).

The fixture library uses an exact-match "FilterPolicy" creator to
exercise the dispatch; the registered FilterPolicy creators are not
pinned (see the model docstring), so the fixture is a model exercise, not
a binary claim.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))

from filter_policy_dispatch_115 import (
    CTRL_TYPEINFO,
    CTRL_VTABLE,
    CTRL_VTABLE_SLOTS,
    DEFAULT_INVOKERS,
    DISPATCH,
    DISPATCHER,
    FIXTURE_INVOKER,
    INLINE_TAIL,
    K_INVALID_ARGUMENT,
    K_NOT_SUPPORTED,
    K_OK,
    LOOKUP,
    STATUS_CTOR,
    STR_CTOR,
    TYPE_FILTER_POLICY,
    WRAPPER,
    ControlBlock,
    FactoryEntry,
    FactoryRecord,
    ObjectLibrary,
    ObjectRegistry,
    SharedSlot,
    Status,
    dispatch,
    lookup,
    null_creator,
    null_creator_with_message,
    pattern_matches,
    policy_library,
    status_message,
    unguarded_creator,
)


def registry_with_policy(parent=None):
    reg = ObjectRegistry(parent=parent)
    reg.add_library(policy_library())
    return reg


class TestStatusMessage(unittest.TestCase):
    def test_join_with_name(self):
        self.assertEqual(
            status_message("Could not load FilterPolicy",
                           "FilterPolicy"),
            "Could not load FilterPolicy: FilterPolicy")

    def test_join_unguarded_keeps_trailing_space(self):
        self.assertEqual(
            status_message(
                "Cannot make a shared FilterPolicy from unguarded one ",
                "FilterPolicy"),
            "Cannot make a shared FilterPolicy from unguarded one "
            ": FilterPolicy")

    def test_join_factory_message(self):
        self.assertEqual(
            status_message("factory refused the name", "FilterPolicy"),
            "factory refused the name: FilterPolicy")

    def test_empty_second_message(self):
        self.assertEqual(status_message("Could not load FilterPolicy", ""),
                         "Could not load FilterPolicy")

    def test_codes(self):
        self.assertEqual((K_OK, K_NOT_SUPPORTED, K_INVALID_ARGUMENT),
                         (0, 3, 4))


class TestPatternMatches(unittest.TestCase):
    def test_exact_only_entry(self):
        self.assertTrue(pattern_matches(
            "FilterPolicy", [], "FilterPolicy"))
        self.assertFalse(pattern_matches(
            "FilterPolicy", [], "FilterPolicyX"))
        self.assertFalse(pattern_matches(
            "FilterPolicy", [], "FilterPolic"))

    def test_ctr_style_modes(self):
        self.assertTrue(pattern_matches("CTR", [("://test", 2)], "CTR"))
        self.assertTrue(
            pattern_matches("CTR", [("://test", 2)], "CTR://test"))
        self.assertFalse(
            pattern_matches("CTR", [("://test", 2)], "CTR://other"))
        self.assertTrue(pattern_matches("ROT13", [(":", 3)], "ROT13:32"))
        self.assertFalse(pattern_matches("ROT13", [(":", 3)], "ROT13:abc"))
        # ASCII digits only: isdigit() accepts non-ASCII digits.
        self.assertFalse(pattern_matches("ROT13", [(":", 3)], "ROT13:\uff14\uff12"))

    def test_pattern_mode_u32_and_utf8_byte_length(self):
        # 0x61f84f6 loads element mode as 32-bit %edx; upper bits are ignored.
        self.assertFalse(pattern_matches("CTR", [("://test", (1 << 32) | 2)], "CTR://testX"))
        self.assertTrue(pattern_matches("CTR", [("://test", (1 << 32) | 2)], "CTR://test"))
        self.assertFalse(pattern_matches("ROT13", [(":", (1 << 32) | 3)], "ROT13:abc"))
        self.assertTrue(pattern_matches("ROT13", [(":", (1 << 32) | 3)], "ROT13:42"))
        self.assertTrue(pattern_matches("P", [(":", (1 << 32) | 0)], "P:"))
        self.assertFalse(pattern_matches("P", [(":", (1 << 32) | 4)], "P:1.2.3"))
        self.assertTrue(pattern_matches("P", [(":", (1 << 32) | 4)], "P:-1.25"))


class TestLookup(unittest.TestCase):
    def test_hit(self):
        rec = lookup(registry_with_policy(), "FilterPolicy")
        self.assertEqual(rec, FactoryRecord(FIXTURE_INVOKER,
                                            FIXTURE_INVOKER))

    def test_miss(self):
        self.assertIsNone(lookup(registry_with_policy(), "AES"))
        self.assertIsNone(lookup(registry_with_policy(), "FilterPolic"))

    def test_parent_recursion(self):
        parent = registry_with_policy()
        child = ObjectRegistry(parent=parent)
        self.assertEqual(lookup(child, "FilterPolicy").invoker,
                         FIXTURE_INVOKER)

    def test_no_parent_miss_is_none(self):
        self.assertIsNone(lookup(ObjectRegistry(), "FilterPolicy"))

    def test_clone_is_a_copy(self):
        reg = registry_with_policy()
        rec = lookup(reg, "FilterPolicy")
        lib = reg.libraries[0]
        entry = lib.entries[TYPE_FILTER_POLICY][0]
        self.assertIsNot(rec, entry.record)
        self.assertEqual(rec, entry.record)


class TestDispatch(unittest.TestCase):
    def test_success(self):
        slot = SharedSlot()
        status, _ = dispatch(registry_with_policy(),
                             "FilterPolicy", slot,
                             DEFAULT_INVOKERS)
        self.assertEqual(status, Status(K_OK))
        self.assertEqual(slot.object,
                         ("FilterPolicy", "FilterPolicy"))
        self.assertIsInstance(slot.control, ControlBlock)
        self.assertEqual(slot.control.vtable, CTRL_VTABLE)
        self.assertEqual((slot.control.use_count, slot.control.weak_count),
                         (1, 1))
        self.assertEqual(slot.control.object, slot.object)

    def test_miss_is_not_supported(self):
        slot = SharedSlot()
        status, _ = dispatch(registry_with_policy(), "AES", slot,
                             DEFAULT_INVOKERS)
        self.assertEqual(
            status,
            Status(K_NOT_SUPPORTED, "Could not load FilterPolicy: AES"))
        self.assertIsNone(slot.object)

    def test_factory_null_is_invalid_argument(self):
        reg = registry_with_policy()
        invokers = dict(DEFAULT_INVOKERS)
        invokers[FIXTURE_INVOKER] = null_creator
        slot = SharedSlot()
        status, _ = dispatch(reg, "FilterPolicy", slot, invokers)
        self.assertEqual(
            status,
            Status(K_INVALID_ARGUMENT,
                   "Could not load FilterPolicy: FilterPolicy"))
        self.assertIsNone(slot.object)

    def test_factory_null_with_message(self):
        reg = registry_with_policy()
        invokers = dict(DEFAULT_INVOKERS)
        invokers[FIXTURE_INVOKER] = null_creator_with_message
        slot = SharedSlot()
        status, _ = dispatch(reg, "FilterPolicy", slot, invokers)
        self.assertEqual(
            status,
            Status(K_INVALID_ARGUMENT,
                   "factory refused the name: FilterPolicy"))
        self.assertIsNone(slot.object)

    def test_factory_null_with_empty_string_message(self):
        # 0x6136e58..0x6136e7b: tests errmsg.size() (0x88(%rsp)) == 0,
        # so an empty string falls back to "Could not load FilterPolicy: <name>"
        # instead of emitting ": FilterPolicy".
        reg = registry_with_policy()
        invokers = dict(DEFAULT_INVOKERS)

        def empty_msg_creator(record, name, raw_slot, message_slot):
            message_slot[0] = ""
            return None

        invokers[FIXTURE_INVOKER] = empty_msg_creator
        slot = SharedSlot()
        status, _ = dispatch(reg, "FilterPolicy", slot, invokers)
        self.assertEqual(
            status,
            Status(K_INVALID_ARGUMENT,
                   "Could not load FilterPolicy: FilterPolicy"))
        self.assertIsNone(slot.object)

    def test_unguarded_return_is_invalid_argument(self):
        reg = registry_with_policy()
        invokers = dict(DEFAULT_INVOKERS)
        invokers[FIXTURE_INVOKER] = unguarded_creator
        slot = SharedSlot()
        status, _ = dispatch(reg, "FilterPolicy", slot, invokers)
        self.assertEqual(
            status,
            Status(K_INVALID_ARGUMENT,
                   "Cannot make a shared FilterPolicy from unguarded one "
                   ": FilterPolicy"))
        self.assertIsNone(slot.object)

    def test_success_replaces_old_policy(self):
        slot = SharedSlot()
        dispatch(registry_with_policy(), "FilterPolicy", slot,
                 DEFAULT_INVOKERS)
        old_control = slot.control
        status, _ = dispatch(registry_with_policy(),
                             "FilterPolicy", slot,
                             DEFAULT_INVOKERS)
        self.assertEqual(status, Status(K_OK))
        self.assertIsNot(slot.control, old_control)
        # The replaced policy's only reference was this slot, so the
        # assignment releases its control block completely.
        self.assertEqual((old_control.use_count, old_control.weak_count),
                         (0, 0))
        self.assertTrue(old_control.disposed)
        self.assertTrue(old_control.destroyed)

    def test_store_releases_shared_old_control_once(self):
        slot = SharedSlot()
        dispatch(registry_with_policy(), "FilterPolicy", slot,
                 DEFAULT_INVOKERS)
        old_control = slot.control
        old_control.use_count = 2  # another slot shares the policy
        dispatch(registry_with_policy(), "FilterPolicy", slot,
                 DEFAULT_INVOKERS)
        self.assertEqual((old_control.use_count, old_control.weak_count),
                         (1, 1))
        self.assertFalse(old_control.disposed)

    def test_release_empties_slot_and_drops_counts(self):
        slot = SharedSlot()
        dispatch(registry_with_policy(), "FilterPolicy", slot,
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
        dispatch(registry_with_policy(), "FilterPolicy", slot,
                 DEFAULT_INVOKERS)
        control = slot.control
        slot.store(slot.object, control)
        self.assertEqual((control.use_count, control.weak_count), (1, 1))
        self.assertFalse(control.disposed)


class TestControlBlock(unittest.TestCase):
    def test_vtable_and_typeinfo(self):
        self.assertEqual(CTRL_VTABLE, 0x64D37F0)
        self.assertEqual(
            CTRL_TYPEINFO,
            "St15_Sp_counted_ptrIPKN7rocksdb12FilterPolicyE"
            "LN9__gnu_cxx12_Lock_policyE2EE")

    def test_five_slots_plus_trailing_zero(self):
        self.assertEqual(
            CTRL_VTABLE_SLOTS,
            [0x60B1DA0, 0x60B1E60, 0x60B1DD0, 0x60B1E70, 0x60B1DF0])


class TestExactTypes(unittest.TestCase):
    def test_status_code_exact_byte(self):
        class Code(int):
            pass

        class Message(str):
            pass

        for code in (True, Code(4), -1, 256):
            with self.assertRaises(ValueError):
                Status(code)
        with self.assertRaises(ValueError):
            Status(K_OK, Message("ok"))
        self.assertEqual(Status(K_INVALID_ARGUMENT, "bad").code,
                         K_INVALID_ARGUMENT)

    def test_factory_record_exact_qwords_and_functor(self):
        for args in ((True, 0x1000), (1 << 64, 0x1000),
                     (0x1000, -1), (0x1000, 0x2000, 16),
                     (0x1000, 0x2000, bytearray(16)),
                     (0x1000, 0x2000, b"\x00" * 3)):
            with self.assertRaises(ValueError):
                FactoryRecord(*args)
        self.assertEqual(FactoryRecord(0x1000, 0x2000).functor,
                         b"\x00" * 16)

    def test_pattern_and_message_exact_text(self):
        class Name(str):
            pass

        for call in (
                lambda: pattern_matches("CTR", [("://test", 2.0)],
                                        "CTR://test"),
                lambda: pattern_matches("CTR", [], Name("CTR")),
                lambda: pattern_matches("CTR", (("://test", 2),),
                                        "CTR://test"),
                lambda: status_message(Name("a"), "b")):
            with self.assertRaises(ValueError):
                call()
        self.assertTrue(pattern_matches("CTR", [("://test", 2)],
                                        "CTR://test"))


class TestIdentities(unittest.TestCase):
    def test_addresses(self):
        self.assertEqual((DISPATCH, LOOKUP), (0x6136B40, 0x6136650))
        self.assertEqual(DISPATCHER, 0x6137290)
        self.assertEqual(WRAPPER, 0x60DAFB0)
        self.assertEqual(STATUS_CTOR, 0x61CF670)
        self.assertEqual(INLINE_TAIL, 0x6136E30)
        self.assertEqual(STR_CTOR, 0x612F730)

    def test_type_name(self):
        self.assertEqual(TYPE_FILTER_POLICY, "FilterPolicy")
        self.assertEqual(len(TYPE_FILTER_POLICY), 12)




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

    def test_dispatch_destroys_record_and_raw_slot_on_failure(self):
        # 0x6136c2d..0x6136c42 & 0x6136cd3..0x6136ce4: raw == None still runs
        # record.destroy() (manager op 3) and tears down any populated raw_slot.
        from filter_policy_dispatch_115 import (
            FIXTURE_MANAGER, ObjectLibrary, ObjectRegistry, FactoryEntry,
        )
        events = []

        class TrackedRecord(FactoryRecord):
            def clone(self):
                return TrackedRecord(self.manager, self.invoker, self.functor)
            def destroy(self):
                events.append("record_destroy")

        class TrackedObj:
            def destroy(self):
                events.append("raw_slot_destroy")

        lib = ObjectLibrary("policy")
        entry = FactoryEntry("FilterPolicy", [], FIXTURE_INVOKER, FIXTURE_MANAGER)
        entry.record = TrackedRecord(FIXTURE_MANAGER, FIXTURE_INVOKER)
        lib.entries[TYPE_FILTER_POLICY] = [entry]
        reg = ObjectRegistry()
        reg.add_library(lib)

        def failing_creator(record, name, raw_slot, message_slot):
            raw_slot[0] = TrackedObj()
            message_slot[0] = "rejected"
            return None

        slot = SharedSlot()
        status, _ = dispatch(reg, "FilterPolicy", slot,
                             {FIXTURE_INVOKER: failing_creator})
        self.assertEqual(status, Status(K_INVALID_ARGUMENT, "rejected: FilterPolicy"))
        self.assertEqual(events, ["record_destroy", "raw_slot_destroy"])
        self.assertIsNone(slot.object)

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
        # 0x61367f1 / 0x613678f / 0x6136bee / 0x6136c54 / 0x6136ca6 / 0x6136cd8:
        # 64-bit zero pointer qwords (0 and 1<<64) act as null pointers.
        from filter_policy_dispatch_115 import FIXTURE_MANAGER
        for null_ptr in (0, 1 << 64):
            slot = SharedSlot()
            slot.control = null_ptr
            self.assertEqual(slot.release(), null_ptr)
            slot.control = null_ptr
            cb = ControlBlock("p")
            self.assertEqual(slot.store("p", cb), null_ptr)

            reg = ObjectRegistry(parent=null_ptr)
            self.assertIsNone(lookup(reg, "FilterPolicy"))

            # Zero low-64-bit manager pointer is treated as empty record (0x613678f).
            lib = ObjectLibrary("zero_mgr")
            entry = FactoryEntry("FilterPolicy", [], FIXTURE_INVOKER, FIXTURE_MANAGER)
            entry.record.manager = null_ptr
            lib.entries[TYPE_FILTER_POLICY] = [entry]
            reg2 = ObjectRegistry(parent=null_ptr)
            reg2.add_library(lib)
            self.assertIsNone(lookup(reg2, "FilterPolicy"))

            # Creator returning zero qword raw pointer takes error path (0x6136bee)
            # and skips destroying zero qword raw_slot[0] (0x6136cd8).
            def zero_raw_creator(record, name, raw_slot, message_slot, _np=null_ptr):
                raw_slot[0] = _np
                return _np

            st, _ = dispatch(registry_with_policy(), "FilterPolicy", SharedSlot(),
                             {FIXTURE_INVOKER: zero_raw_creator})
            self.assertEqual(st.code, K_INVALID_ARGUMENT)
            self.assertIn("Could not load FilterPolicy", st.message)

            # Non-null raw return with zero qword raw_slot[0] hits unguarded error (0x6136c54).
            def zero_slot_creator(record, name, raw_slot, message_slot, _np=null_ptr):
                raw_slot[0] = _np
                return ("OrphanPolicy", name)

            st2, _ = dispatch(registry_with_policy(), "FilterPolicy", SharedSlot(),
                              {FIXTURE_INVOKER: zero_slot_creator})
            self.assertEqual(st2.code, K_INVALID_ARGUMENT)
            self.assertIn("Cannot make a shared FilterPolicy from unguarded one ", st2.message)


if __name__ == "__main__":
    unittest.main()
