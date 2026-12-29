"""Tests for the SystemClock registry factory dispatch model (node #115).

Bound to work/hl-node-115.bin
(sha256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).

The fixture library uses an exact-match "TimeEmulatedSystemClock" creator
to exercise the dispatch; the registered SystemClock creators are not
pinned (see the model docstring), so the fixture is a model exercise, not
a binary claim.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))

from system_clock_dispatch_115 import (
    CTRL_TYPEINFO,
    CTRL_VTABLE,
    CTRL_VTABLE_SLOTS,
    DEFAULT_INVOKERS,
    DISPATCH,
    DISPATCHER,
    FIXTURE_INVOKER,
    K_INVALID_ARGUMENT,
    K_NOT_SUPPORTED,
    K_OK,
    LOOKUP,
    STATUS_CTOR,
    STATUS_MOVE_ASSIGN,
    STR_CTOR,
    TYPE_SYSTEM_CLOCK,
    WRAPPER,
    ControlBlock,
    FactoryEntry,
    FactoryRecord,
    ObjectLibrary,
    ObjectRegistry,
    SharedSlot,
    Status,
    clock_library,
    dispatch,
    lookup,
    null_creator,
    null_creator_with_message,
    pattern_matches,
    status_message,
    unguarded_creator,
)


def registry_with_clock(parent=None):
    reg = ObjectRegistry(parent=parent)
    reg.add_library(clock_library())
    return reg


class TestStatusMessage(unittest.TestCase):
    def test_join_with_name(self):
        self.assertEqual(
            status_message("Could not load SystemClock",
                           "TimeEmulatedSystemClock"),
            "Could not load SystemClock: TimeEmulatedSystemClock")

    def test_join_unguarded_keeps_trailing_space(self):
        self.assertEqual(
            status_message(
                "Cannot make a shared SystemClock from unguarded one ",
                "TimeEmulatedSystemClock"),
            "Cannot make a shared SystemClock from unguarded one "
            ": TimeEmulatedSystemClock")

    def test_join_factory_message(self):
        self.assertEqual(
            status_message("factory refused the name",
                           "TimeEmulatedSystemClock"),
            "factory refused the name: TimeEmulatedSystemClock")

    def test_empty_second_message(self):
        self.assertEqual(status_message("Could not load SystemClock", ""),
                         "Could not load SystemClock")

    def test_codes(self):
        self.assertEqual((K_OK, K_NOT_SUPPORTED, K_INVALID_ARGUMENT),
                         (0, 3, 4))


    def test_multidimensional_memoryview_refused(self):
        import system_clock_dispatch_115 as _mod
        flat = bytes(range(64))
        for view in (memoryview(flat).cast('B', shape=[8, 8]),
                     memoryview(flat).cast('B', shape=[64, 1]),
                     memoryview(b'a').cast('B', shape=[])):
            with self.assertRaisesRegex(ValueError, 'contiguous'):
                _mod._bytes(view, 'buffer')
        self.assertEqual(_mod._bytes(memoryview(flat), 'buffer'), flat)
        self.assertEqual(
            _mod._bytes(memoryview(b'abcd').cast('H'), 'buffer'), b'abcd')

class TestPatternMatches(unittest.TestCase):
    def test_exact_only_entry(self):
        self.assertTrue(pattern_matches(
            "TimeEmulatedSystemClock", [], "TimeEmulatedSystemClock"))
        self.assertFalse(pattern_matches(
            "TimeEmulatedSystemClock", [], "TimeEmulatedSystemClockX"))
        self.assertFalse(pattern_matches(
            "TimeEmulatedSystemClock", [], "TimeEmulatedSystemCloc"))

    def test_ctr_style_modes(self):
        self.assertTrue(pattern_matches("CTR", [("://test", 2)], "CTR"))
        self.assertTrue(
            pattern_matches("CTR", [("://test", 2)], "CTR://test"))
        self.assertFalse(
            pattern_matches("CTR", [("://test", 2)], "CTR://other"))
        self.assertTrue(pattern_matches("ROT13", [(":", 3)], "ROT13:32"))
        self.assertFalse(pattern_matches("ROT13", [(":", 3)], "ROT13:abc"))


    def test_pattern_matcher_0x61f8430_rules(self):
        # 0x61f85cc allows one leading '-' for mode 3 integer tails.
        self.assertTrue(pattern_matches("ROT13", [(":", 3)], "ROT13:-5"))
        self.assertFalse(pattern_matches("ROT13", [(":", 3)], "ROT13:-"))
        # 0x61f852e requires every element to match (no partial stop).
        self.assertFalse(
            pattern_matches("A", [(":", 1), ("/", 2)], "A:foo"))
        self.assertTrue(
            pattern_matches("A", [(":", 1), ("/", 2)], "A:foo/"))
        # Modes 0 (any), 1 (non-empty), and 4 (decimal).
        self.assertTrue(pattern_matches("P", [(":", 0)], "P:"))
        self.assertTrue(pattern_matches("P", [(":", 0)], "P:anything"))
        self.assertFalse(pattern_matches("P", [(":", 1)], "P:"))
        self.assertTrue(pattern_matches("P", [(":", 1)], "P:x"))
        self.assertTrue(pattern_matches("P", [(":", 4)], "P:-1.25"))
        self.assertFalse(pattern_matches("P", [(":", 4)], "P:abc"))


class TestLookup(unittest.TestCase):
    def test_hit(self):
        rec = lookup(registry_with_clock(), "TimeEmulatedSystemClock")
        self.assertEqual(rec, FactoryRecord(FIXTURE_INVOKER,
                                            FIXTURE_INVOKER))

    def test_miss(self):
        self.assertIsNone(lookup(registry_with_clock(), "AES"))
        self.assertIsNone(lookup(registry_with_clock(), "SystemClock"))

    def test_parent_recursion(self):
        parent = registry_with_clock()
        child = ObjectRegistry(parent=parent)
        self.assertEqual(lookup(child, "TimeEmulatedSystemClock").invoker,
                         FIXTURE_INVOKER)

    def test_no_parent_miss_is_none(self):
        self.assertIsNone(lookup(ObjectRegistry(),
                                 "TimeEmulatedSystemClock"))

    def test_clone_is_a_copy(self):
        reg = registry_with_clock()
        rec = lookup(reg, "TimeEmulatedSystemClock")
        lib = reg.libraries[0]
        entry = lib.entries[TYPE_SYSTEM_CLOCK][0]
        self.assertIsNot(rec, entry.record)
        self.assertEqual(rec, entry.record)


class TestDispatch(unittest.TestCase):
    def test_success(self):
        slot = SharedSlot()
        status, _ = dispatch(registry_with_clock(),
                             "TimeEmulatedSystemClock", slot,
                             DEFAULT_INVOKERS)
        self.assertEqual(status, Status(K_OK))
        self.assertEqual(slot.object,
                         ("TimeEmulatedSystemClock",
                          "TimeEmulatedSystemClock"))
        self.assertIsInstance(slot.control, ControlBlock)
        self.assertEqual(slot.control.vtable, CTRL_VTABLE)
        self.assertEqual((slot.control.use_count, slot.control.weak_count),
                         (1, 1))
        self.assertEqual(slot.control.object, slot.object)

    def test_miss_is_not_supported(self):
        slot = SharedSlot()
        status, _ = dispatch(registry_with_clock(), "AES", slot,
                             DEFAULT_INVOKERS)
        self.assertEqual(
            status,
            Status(K_NOT_SUPPORTED, "Could not load SystemClock: AES"))
        self.assertIsNone(slot.object)

    def test_factory_null_is_invalid_argument(self):
        reg = registry_with_clock()
        invokers = dict(DEFAULT_INVOKERS)
        invokers[FIXTURE_INVOKER] = null_creator
        slot = SharedSlot()
        status, _ = dispatch(reg, "TimeEmulatedSystemClock", slot, invokers)
        self.assertEqual(
            status,
            Status(K_INVALID_ARGUMENT,
                   "Could not load SystemClock: TimeEmulatedSystemClock"))
        self.assertIsNone(slot.object)

    def test_factory_null_with_message(self):
        reg = registry_with_clock()
        invokers = dict(DEFAULT_INVOKERS)
        invokers[FIXTURE_INVOKER] = null_creator_with_message
        slot = SharedSlot()
        status, _ = dispatch(reg, "TimeEmulatedSystemClock", slot, invokers)
        self.assertEqual(
            status,
            Status(K_INVALID_ARGUMENT,
                   "factory refused the name: TimeEmulatedSystemClock"))
        self.assertIsNone(slot.object)

    def test_unguarded_return_is_invalid_argument(self):
        reg = registry_with_clock()
        invokers = dict(DEFAULT_INVOKERS)
        invokers[FIXTURE_INVOKER] = unguarded_creator
        slot = SharedSlot()
        status, _ = dispatch(reg, "TimeEmulatedSystemClock", slot, invokers)
        self.assertEqual(
            status,
            Status(K_INVALID_ARGUMENT,
                   "Cannot make a shared SystemClock from unguarded one "
                   ": TimeEmulatedSystemClock"))
        self.assertIsNone(slot.object)

    def test_success_replaces_old_clock(self):
        slot = SharedSlot()
        dispatch(registry_with_clock(), "TimeEmulatedSystemClock", slot,
                 DEFAULT_INVOKERS)
        old_control = slot.control
        status, _ = dispatch(registry_with_clock(),
                             "TimeEmulatedSystemClock", slot,
                             DEFAULT_INVOKERS)
        self.assertEqual(status, Status(K_OK))
        self.assertIsNot(slot.control, old_control)


class TestDisassemblyDivergences(unittest.TestCase):
    NAME = "TimeEmulatedSystemClock"

    def _replace(self, use, weak):
        slot = SharedSlot()
        dispatch(registry_with_clock(), self.NAME, slot, DEFAULT_INVOKERS)
        old = slot.control
        old.use_count, old.weak_count = use, weak
        dispatch(registry_with_clock(), self.NAME, slot, DEFAULT_INVOKERS)
        self.assertIsNot(slot.control, old)
        self.assertEqual((slot.control.use_count, slot.control.weak_count),
                         (1, 1))
        return old

    def test_old_control_released_last_owner(self):
        # 0x5fd41bf loads the old control, 0x5fd41d2 calls _M_release.
        old = self._replace(1, 1)
        self.assertEqual((old.use_count, old.weak_count), (0, 0))
        self.assertTrue(old.disposed and old.destroyed)

    def test_old_control_released_shared(self):
        old = self._replace(3, 1)
        self.assertEqual((old.use_count, old.weak_count), (2, 1))
        self.assertFalse(old.disposed or old.destroyed)

    def test_old_control_released_weak_observer(self):
        old = self._replace(1, 2)
        self.assertEqual((old.use_count, old.weak_count), (0, 1))
        self.assertTrue(old.disposed)
        self.assertFalse(old.destroyed)

    def test_empty_factory_message_is_unset(self):
        # 0x5fd4348/0x5fd435a test the string length, not a pointer.
        def creator(record, name, raw_slot, message_slot):
            message_slot[0] = ""
            return None
        status, _ = dispatch(registry_with_clock(), self.NAME, SharedSlot(),
                             {FIXTURE_INVOKER: creator})
        self.assertEqual(status, Status(
            K_INVALID_ARGUMENT, "Could not load SystemClock: " + self.NAME))

    def test_factory_null_destroys_record_and_leftover_raw_slot(self):
        # 0x5fd43f0/0x5fd4424 jump back to 0x5fd414b so manager op 3 runs at
        # 0x5fd4153..0x5fd4168 and the epilogue destroys any unique_ptr object
        # remaining in 0x28(%rsp) at 0x5fd41fa..0x5fd4207.
        from unittest import mock

        destroyed_records = []
        orig_destroy = FactoryRecord.destroy

        def spy_destroy(rec):
            destroyed_records.append(rec)
            return orig_destroy(rec)

        class LeftoverClock:
            def __init__(self):
                self.destroyed = False

            def destroy(self):
                self.destroyed = True

        leftover = LeftoverClock()
        observed_slot = []

        def failing_with_leftover(record, name, raw_slot, message_slot):
            raw_slot[0] = leftover
            observed_slot.append(raw_slot)
            message_slot[0] = "partial init failed"
            return None

        slot = SharedSlot()
        with mock.patch.object(FactoryRecord, "destroy", spy_destroy):
            status, _ = dispatch(
                registry_with_clock(), self.NAME, slot,
                {FIXTURE_INVOKER: failing_with_leftover})
        self.assertEqual(
            status,
            Status(K_INVALID_ARGUMENT, "partial init failed: " + self.NAME))
        self.assertEqual(len(destroyed_records), 1)
        self.assertTrue(leftover.destroyed)
        self.assertIsNone(observed_slot[0][0])
        self.assertIsNone(slot.object)

    def test_raising_creator_destroys_record_and_leftover(self):
        # A creator that raises unwinds through the dispatch: the
        # raw_slot unique_ptr and the cloned record are destroyed
        # on the way out, as on the raw == NULL path, and the
        # exception itself still propagates.
        from unittest import mock

        destroyed_records = []
        orig_destroy = FactoryRecord.destroy

        def spy_destroy(rec):
            destroyed_records.append(rec)
            return orig_destroy(rec)

        class LeftoverClock:
            def __init__(self):
                self.destroyed = False

            def destroy(self):
                self.destroyed = True

        leftover = LeftoverClock()
        observed_slot = []

        def raising_with_leftover(record, name, raw_slot,
                                  message_slot):
            raw_slot[0] = leftover
            observed_slot.append(raw_slot)
            raise RuntimeError("creator boom")

        slot = SharedSlot()
        with mock.patch.object(FactoryRecord, "destroy", spy_destroy):
            with self.assertRaises(RuntimeError):
                dispatch(registry_with_clock(), self.NAME, slot,
                         {FIXTURE_INVOKER: raising_with_leftover})
        self.assertEqual(len(destroyed_records), 1)
        self.assertTrue(leftover.destroyed)
        self.assertIsNone(observed_slot[0][0])
        self.assertIsNone(slot.object)

    def test_null_manager_record_moves_to_next_library(self):
        # 0x5fd3e80..0x5fd3e9a: a matched record with a null manager
        # ends this library's scan and the walk continues.
        reg = registry_with_clock()
        empty = ObjectLibrary("empty")
        empty.entries[TYPE_SYSTEM_CLOCK] = [
            FactoryEntry(self.NAME, [], 0x1234, 0),
            FactoryEntry(self.NAME, [], 0x5678, 0x5678)]
        reg.add_library(empty)
        self.assertEqual(lookup(reg, self.NAME).invoker, FIXTURE_INVOKER)
        reg.libraries.pop(0)
        self.assertIsNone(lookup(reg, self.NAME))


class TestControlBlock(unittest.TestCase):
    def test_vtable_and_typeinfo(self):
        self.assertEqual(CTRL_VTABLE, 0x64CDF38)
        self.assertEqual(
            CTRL_TYPEINFO,
            "St15_Sp_counted_ptrIPN7rocksdb11SystemClockE"
            "LN9__gnu_cxx12_Lock_policyE2EE")

    def test_five_slots(self):
        self.assertEqual(
            CTRL_VTABLE_SLOTS,
            [0x5FCC690, 0x5FCC800, 0x5FCC750, 0x5FCC810, 0x5FCC770])


class TestIdentities(unittest.TestCase):
    def test_addresses(self):
        self.assertEqual((DISPATCH, LOOKUP), (0x5FD4080, 0x5FD3D00))
        self.assertEqual(DISPATCHER, 0x5FD46C0)
        self.assertEqual(WRAPPER, 0x5FD4C30)
        self.assertEqual(STATUS_CTOR, 0x61CF670)
        self.assertEqual(STATUS_MOVE_ASSIGN, 0x5FCDF70)
        self.assertEqual(STR_CTOR, 0x5FCD890)

    def test_type_name(self):
        self.assertEqual(TYPE_SYSTEM_CLOCK, "SystemClock")
        self.assertEqual(len(TYPE_SYSTEM_CLOCK), 11)


class TestNativeWidthExactness(unittest.TestCase):
    def test_exact_reads(self):
        for make in (lambda: Status(True),
                     lambda: Status(1, b"msg"),
                     lambda: FactoryRecord(True, 1),
                     lambda: FactoryRecord(1, 2, functor=16),
                     lambda: FactoryRecord(1, 2, functor=b"short"),
                     lambda: pattern_matches(b"a", [], "a"),
                     lambda: lookup(ObjectRegistry(), b"name")):
            with self.assertRaises(ValueError):
                make()
        self.assertFalse(pattern_matches("a", [(":", 3)], "a:٣"))
        self.assertTrue(pattern_matches("a", [(":", 3)], "a:3"))
        # A cyclic parent chain refuses instead of looping.
        reg = ObjectRegistry()
        reg.parent = reg
        with self.assertRaises(ValueError):
            lookup(reg, "TimeEmulatedSystemClock")
        # A malformed out slot refuses before the creator runs.
        calls = []
        registry = ObjectRegistry()
        registry.add_library(clock_library())
        with self.assertRaises(ValueError):
            dispatch(registry, "TimeEmulatedSystemClock", [],
                     {FIXTURE_INVOKER:
                      lambda *a: calls.append(a)})
        self.assertEqual(calls, [])


class BufferSubclassTests(unittest.TestCase):
    def test_buffer_subclass_spelling_refused(self):
        class LyingBytes(bytes):
            def __bytes__(self):
                return b"\x01" + b"\x00" * 15

        class LyingBytearray(bytearray):
            def __bytes__(self):
                return b"\x01" + b"\x00" * 15

        for bad in (LyingBytes(b"\x00" * 16), LyingBytearray(16)):
            with self.assertRaises(ValueError):
                FactoryRecord(1, 2, functor=bad)
        self.assertEqual(
            FactoryRecord(1, 2, functor=bytearray(16)).functor,
            b"\x00" * 16)


    def test_zero_pointer_qwords_treated_as_null(self):
        # 0x5fd3eb3 / 0x5fd3e57 / 0x5fd412a / 0x5fd417a / 0x5fd41cd / 0x5fd41ff:
        # 64-bit zero pointer qwords (0 and 1<<64) behave as null pointers.
        for null_ptr in (0, 1 << 64):
            reg = ObjectRegistry(parent=null_ptr)
            self.assertIsNone(lookup(reg, "TimeEmulatedSystemClock"))

            slot = SharedSlot()
            slot.store(null_ptr, null_ptr)
            st_ok, _ = dispatch(registry_with_clock(), "TimeEmulatedSystemClock",
                                slot, DEFAULT_INVOKERS)
            self.assertEqual(st_ok.code, K_OK)

            def zero_raw_creator(record, name, raw_slot, message_slot, _np=null_ptr):
                raw_slot[0] = _np
                return _np

            st_err, _ = dispatch(registry_with_clock(), "TimeEmulatedSystemClock",
                                 SharedSlot(), {FIXTURE_INVOKER: zero_raw_creator})
            self.assertEqual(st_err.code, K_INVALID_ARGUMENT)
            self.assertIn("Could not load SystemClock", st_err.message)

            def zero_slot_creator(record, name, raw_slot, message_slot, _np=null_ptr):
                raw_slot[0] = _np
                return ("OrphanClock", name)

            st_ung, _ = dispatch(registry_with_clock(), "TimeEmulatedSystemClock",
                                 SharedSlot(), {FIXTURE_INVOKER: zero_slot_creator})
            self.assertEqual(st_ung.code, K_INVALID_ARGUMENT)
            self.assertIn("Cannot make a shared SystemClock from unguarded one ", st_ung.message)


if __name__ == "__main__":
    unittest.main()
