"""Tests for the EncryptedFileSystemImpl factory model (node #115).

Bound to work/hl-node-115.bin
(sha256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).
"""
import unittest
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

from encrypted_fs_factory_115 import (
    CALLBACKS,
    GROUP_MAP,
    GROUP_NAME,
    MANAGER_TYPEINFO,
    MAP_ENTRIES,
    OBJECT_SIZE,
    REGISTRY,
    TARGET_MAP,
    VTABLE_CONFIG,
    VTABLE_FS,
    VTABLE_IMPL,
    VTABLE_WRAPPER,
    ControlBlock,
    EncryptedFileSystemImpl,
    OutSlot,
    SharedPtr,
    build_provider_record,
    build_target_record,
    create_encrypted_fs,
    create_registered_encrypted_fs,
    OptionRecord,
    manager_op,
)


class TestFactory(unittest.TestCase):
    def test_object_layout(self):
        wrapped = SharedPtr("fs", ControlBlock())
        cipher = SharedPtr("cipher", ControlBlock())
        slot = OutSlot()
        status, obj = create_encrypted_fs(wrapped, cipher, slot)
        self.assertEqual(status, 0)
        self.assertIs(slot.current, obj)
        self.assertEqual(obj.size, OBJECT_SIZE)
        self.assertEqual(obj.vtable, VTABLE_IMPL)
        self.assertEqual(obj.fs_vtable, VTABLE_FS)
        self.assertEqual(obj.name(), "EncryptedFileSystem")

    def test_wrapped_fs_stored_at_plus_0x20(self):
        control = ControlBlock(use_count=1)
        wrapped = SharedPtr("fs", control)
        _, obj = create_encrypted_fs(wrapped, SharedPtr(), OutSlot())
        self.assertEqual(obj.wrapped_fs.ptr, "fs")
        self.assertIs(obj.wrapped_fs.control, control)
        self.assertEqual(control.use_count, 2)  # copied once

    def test_cipher_stored_at_plus_0x30(self):
        control = ControlBlock(use_count=1)
        cipher = SharedPtr("cipher", control)
        _, obj = create_encrypted_fs(SharedPtr(), cipher, OutSlot())
        self.assertEqual(obj.cipher.ptr, "cipher")
        self.assertIs(obj.cipher.control, control)
        self.assertEqual(control.use_count, 2)  # copied once

    def test_null_cipher(self):
        _, obj = create_encrypted_fs(SharedPtr(), SharedPtr(), OutSlot())
        self.assertTrue(obj.cipher.is_null())
        self.assertTrue(obj.wrapped_fs.is_null())
        self.assertEqual(obj.name(), "EncryptedFileSystem")

    def test_groups_registered_in_order(self):
        _, obj = create_encrypted_fs(SharedPtr(), SharedPtr(), OutSlot())
        self.assertEqual(obj.groups, [("", TARGET_MAP),
                                     (GROUP_NAME, GROUP_MAP)])
        self.assertEqual(GROUP_NAME, "EncryptionProvider")

    def test_out_slot_replacement_destroys_old(self):
        slot = OutSlot()
        _, old = create_encrypted_fs(SharedPtr(), SharedPtr(), slot)
        _, new = create_encrypted_fs(SharedPtr(), SharedPtr(), slot)
        self.assertIs(slot.current, new)
        self.assertTrue(old.destroyed)
        self.assertIn("sized delete 0x40", old.destroy_log)

    def test_out_slot_empty_no_destroy(self):
        slot = OutSlot()
        _, obj = create_encrypted_fs(SharedPtr(), SharedPtr(), slot)
        self.assertIs(slot.current, obj)
        self.assertFalse(obj.destroyed)


class TestDestroyOrder(unittest.TestCase):
    def test_complete_dtor_releases_cipher_first(self):
        cipher = SharedPtr("c", ControlBlock())
        wrapped = SharedPtr("w", ControlBlock())
        _, obj = create_encrypted_fs(wrapped, cipher, OutSlot())
        obj.destroy()
        self.assertEqual(obj.destroy_log, [
            "reset vtable to impl",
            "release cipher",
            "reset vtable to wrapper",
            "release wrapped fs",
            "group dtor",
        ])
        self.assertEqual(obj.groups, [])
        self.assertTrue(obj.destroyed)

    def test_deleting_dtor_adds_sized_delete(self):
        _, obj = create_encrypted_fs(SharedPtr(), SharedPtr(), OutSlot())
        size = obj.deleting_destroy()
        self.assertEqual(size, 0x40)
        self.assertEqual(obj.destroy_log[-1], "sized delete 0x40")

    def test_null_members_skip_release(self):
        _, obj = create_encrypted_fs(SharedPtr(), SharedPtr(), OutSlot())
        obj.destroy()
        self.assertNotIn("release cipher", obj.destroy_log)
        self.assertNotIn("release wrapped fs", obj.destroy_log)


class TestMaps(unittest.TestCase):
    def test_provider_record(self):
        rec = build_provider_record()
        self.assertEqual(rec.type, 22)
        self.assertEqual(rec.verification, 1)
        self.assertEqual(rec.flags, 0x400)
        self.assertEqual(rec.offset, 0)
        self.assertEqual(rec.pack(), 0x100000016)
        self.assertEqual(rec.callbacks, CALLBACKS)

    def test_target_record(self):
        rec = build_target_record()
        self.assertEqual(rec.type, 22)
        self.assertEqual(rec.verification, 1)
        self.assertEqual(rec.flags, 0x2400)
        self.assertEqual(rec.offset, 0)
        self.assertEqual(rec.pack(), 0x100000016)

    def test_map_entries(self):
        self.assertEqual(MAP_ENTRIES[0x6505300]["provider"]["flags"], 0x400)
        self.assertEqual(MAP_ENTRIES[0x65051E0]["target"]["flags"], 0x2400)
        self.assertEqual(MAP_ENTRIES[0x65051E0]["target"]["type"], 22)


class TestRegisteredFactory(unittest.TestCase):
    def test_creates_blank_impl(self):
        slot = OutSlot()
        err = [""]
        obj = create_registered_encrypted_fs(slot, err)
        self.assertIsNotNone(obj)
        self.assertIs(slot.current, obj)
        self.assertTrue(obj.wrapped_fs.is_null())
        self.assertTrue(obj.cipher.is_null())
        self.assertEqual(err[0], "")  # no error on success

    def test_error_path_fills_error_string(self):
        slot = OutSlot()
        err = [""]
        obj = create_registered_encrypted_fs(slot, err, fail=True)
        self.assertIsNone(obj)
        self.assertEqual(err[0], "Status(error)")


class TestRegistryAndManager(unittest.TestCase):
    def test_registry_entries(self):
        self.assertEqual(REGISTRY["EncryptedFileSystem"]["factory"], 0x5FE7A20)
        self.assertEqual(REGISTRY["EncryptedFileSystem"]["manager"], 0x5FE5700)
        self.assertEqual(len(REGISTRY), 5)
        self.assertIn("ReadOnlyFilesystem", REGISTRY)
        self.assertIn("MemoryFileSystem", REGISTRY)

    def test_manager_op_get_typeinfo(self):
        holder = [None]
        self.assertEqual(manager_op(0, holder), 0)
        self.assertEqual(holder[0], MANAGER_TYPEINFO)

    def test_manager_op_store_functor(self):
        holder = [None]
        self.assertEqual(manager_op(1, holder, rsi=0xF00D), 0)
        self.assertEqual(holder[0], 0xF00D)

    def test_manager_op_other_returns_zero(self):
        holder = [None]
        self.assertEqual(manager_op(2, holder), 0)
        self.assertIsNone(holder[0])

    def test_vtable_constants(self):
        self.assertEqual(VTABLE_IMPL, 0x64CFCA0)
        self.assertEqual(VTABLE_WRAPPER, 0x64CF200)
        self.assertEqual(VTABLE_FS, 0x64CF008)
        self.assertEqual(VTABLE_CONFIG, 0x64D3430)


class TestNativeWidthExactness(unittest.TestCase):
    def test_bool_float_spellings_refuse(self):
        # Construction is a field write and refuses up front.
        with self.assertRaises(ValueError):
            ControlBlock(use_count=True)
        with self.assertRaises(ValueError):
            ControlBlock(weak_count=1.0)
        control = ControlBlock()
        control.use_count = True
        with self.assertRaises(ValueError):
            control.bump_use()
        self.assertIs(control.use_count, True)
        with self.assertRaises(ValueError):
            control.release()
        control = ControlBlock()
        control.weak_count = True
        with self.assertRaises(ValueError):
            control.bump_use()
        self.assertEqual(control.use_count, 1)
        for make in (lambda: OptionRecord(True, 1, 0),
                     lambda: OptionRecord(0, 1.0, 0),
                     lambda: OptionRecord(0, 1, True)):
            with self.assertRaises(ValueError):
                make()
        holder = [None]
        for bad_op in (True, 0.0, 1.0):
            with self.assertRaises(ValueError):
                manager_op(bad_op, holder)
        self.assertIsNone(holder[0])
        # Wide record fields wrap at dword width.
        record = OptionRecord(1 << 32, (1 << 32) + 1, 1 << 32)
        self.assertEqual((record.offset, record.verification,
                          record.flags), (0, 1, 0x400))

    def test_manager_stored_pointer_exact(self):
        holder = [None]
        for bad in (True, 1.0):
            with self.assertRaises(ValueError):
                manager_op(1, holder, bad)
            self.assertIsNone(holder[0])
        manager_op(1, holder, (1 << 64) | 0x1234)
        self.assertEqual(holder[0], 0x1234)
        # rsi is unread on the other arms.
        manager_op(0, holder, True)
        manager_op(7, holder, True)

    def test_manager_holder_must_be_exact_list(self):
        # The holder is the one-qword destination slot: a dict
        # aliases it by key, a list subclass can drop the store
        # while the manager returns 0, and a tuple/str/empty
        # list crashes raw instead of refusing.
        class DroppingList(list):
            def __setitem__(self, index, value):
                pass

        for bad_holder in ({0: None}, (None,), "x", [],
                           DroppingList([None])):
            for op in (0, 1):
                with self.subTest(holder=type(bad_holder).__name__,
                                  op=op):
                    with self.assertRaises(ValueError):
                        manager_op(op, bad_holder, 0x1234)
        # The non-storing arms never dereference rdi, so the
        # holder is unread there, like rsi.
        self.assertEqual(manager_op(7, {0: None}), 0)
        holder = [None]
        self.assertEqual(manager_op(0, holder), 0)
        self.assertEqual(holder[0], MANAGER_TYPEINFO)


class TestIndependentControlWords(unittest.TestCase):
    def test_destruction_only_tests_the_control_words(self):
        # Slots +0x38 and +0x28 select releases. An alias can be non-null
        # without owning anything, or null while sharing a live owner.
        for deleting in (False, True):
            for mask in range(16):
                for zero in (None, 0, 1 << 64, -(1 << 64)):
                    with self.subTest(deleting=deleting, mask=mask, zero=zero):
                        fs = ControlBlock() if mask & 2 else zero
                        cipher = ControlBlock() if mask & 8 else zero
                        _, obj = create_encrypted_fs(
                            SharedPtr("fs" if mask & 1 else zero, fs),
                            SharedPtr("cipher" if mask & 4 else zero, cipher),
                            OutSlot())
                        if mask & 2:
                            self.assertEqual(fs.use_count, 2)
                        if mask & 8:
                            self.assertEqual(cipher.use_count, 2)
                        expected = ["reset vtable to impl"]
                        if mask & 8:
                            expected.append("release cipher")
                        expected.append("reset vtable to wrapper")
                        if mask & 2:
                            expected.append("release wrapped fs")
                        expected.append("group dtor")
                        if deleting:
                            self.assertEqual(obj.deleting_destroy(), 0x40)
                            expected.append("sized delete 0x40")
                        else:
                            obj.destroy()
                        self.assertEqual(obj.destroy_log, expected)
                        if mask & 2:
                            self.assertEqual(fs.use_count, 1)
                        if mask & 8:
                            self.assertEqual(cipher.use_count, 1)

    def test_destroy_does_not_inspect_the_alias(self):
        class OwnerOnly(SharedPtr):
            def __init__(self, control):
                self.control = control

            @property
            def ptr(self):
                raise AssertionError("object pointer read during destruction")

            def release(self):
                return self.control.release()

        obj = EncryptedFileSystemImpl(SharedPtr(), SharedPtr())
        obj.wrapped_fs = OwnerOnly(None)
        owner = ControlBlock(2)
        obj.cipher = OwnerOnly(owner)
        obj.destroy()
        self.assertEqual(owner.use_count, 1)
        self.assertEqual(obj.destroy_log, ["reset vtable to impl", "release cipher",
                                         "reset vtable to wrapper", "group dtor"])


class TestNullQwordPointers(unittest.TestCase):
    def test_null_qword_shared_ptr_and_out_slot(self):
        # ptr/control and the out-slot old object are pointer
        # qwords: a plain 0 (or 2**64 wrapping to it) is the null
        # that copies/releases/destroys nothing, exactly like None.
        for null_qword in (0, 2 ** 64):
            ptr = SharedPtr(null_qword, null_qword)
            self.assertTrue(ptr.is_null())
            self.assertTrue(ptr.copy().is_null())
            self.assertFalse(ptr.release())
            _, obj = create_encrypted_fs(
                SharedPtr(null_qword, null_qword),
                SharedPtr(null_qword, null_qword), OutSlot())
            obj.destroy()
            self.assertNotIn("release cipher", obj.destroy_log)
            self.assertNotIn("release wrapped fs", obj.destroy_log)
            slot = OutSlot(current=null_qword)
            self.assertEqual(slot.store(obj), null_qword)
            self.assertIs(slot.current, obj)


class TestDeletedModelledFields(unittest.TestCase):
    def test_deleted_modelled_fields_refuse_cleanly(self):
        # A field deleted after construction crashed raw with
        # AttributeError instead of refusing like every other
        # malformed spelling. Unread arms stay unread.
        for name in ("use_count", "weak_count"):
            control = ControlBlock()
            delattr(control, name)
            with self.assertRaises(ValueError):
                control.bump_use()
            control = ControlBlock()
            delattr(control, name)
            with self.assertRaises(ValueError):
                control.release()
        ptr = SharedPtr()
        del ptr.ptr
        with self.assertRaises(ValueError):
            ptr.is_null()
        ptr = SharedPtr()
        del ptr.control
        with self.assertRaises(ValueError):
            ptr.copy()
        for name in ("offset", "flags", "verification", "type"):
            record = build_target_record()
            delattr(record, name)
            with self.assertRaises(ValueError):
                record.pack()
        record = build_target_record()
        del record.callbacks
        self.assertEqual(record.pack(), build_target_record().pack())
        slot = OutSlot()
        del slot.current
        with self.assertRaises(ValueError):
            slot.store(None)
        for name in ("destroy_log", "cipher", "wrapped_fs"):
            obj = EncryptedFileSystemImpl(SharedPtr(), SharedPtr())
            delattr(obj, name)
            with self.assertRaises(ValueError):
                obj.destroy()
        # groups is write-only in destroy, and ptr is unread in
        # release: deleting either stays harmless there.
        obj = EncryptedFileSystemImpl(SharedPtr(), SharedPtr())
        del obj.groups
        obj.destroy()
        ptr = SharedPtr("x", None)
        del ptr.ptr
        self.assertFalse(ptr.release())


class TestControlBlockRelease5d350c0(unittest.TestCase):
    def test_control_block_release_updates_weak_count_per_5d350c0(self):
        # (1, 1) fast path zeroes both use_count and weak_count and destroys block.
        cb1 = ControlBlock(1, 1)
        self.assertTrue(cb1.release())
        self.assertEqual((cb1.use_count, cb1.weak_count), (0, 0))
        self.assertTrue(cb1.destroyed)
        # (1, 2) slow path (0x5d35070) drops use -> 0 and weak -> 1 without destroying block.
        cb2 = ControlBlock(1, 2)
        self.assertTrue(cb2.release())
        self.assertEqual((cb2.use_count, cb2.weak_count), (0, 1))
        self.assertFalse(cb2.destroyed)


    def test_release_reloads_weak_count_after_dispose_0x5d35070(self):
        cb = ControlBlock(use_count=1, weak_count=2)
        seen = []
        def _dispose():
            seen.append((cb.use_count, cb.weak_count))
            cb.weak_count = 1
        cb.dispose = _dispose
        self.assertTrue(cb.release())
        self.assertEqual(seen, [(0, 2)])
        self.assertEqual(cb.weak_count, 0)
        self.assertTrue(cb.destroyed)



def _pinned_constants_refused_0945():
    # OBJECT_SIZE/vtables/group maps rebound put a substituted layout
    # and registrations on the built object, CALLBACKS rebound rode into
    # the option records, MASK64 rebound read a live pointer as null,
    # MANAGER_TYPEINFO rebound stored another typeinfo; any name deleted
    # crashed raw or passed silently. The names could be rebound or
    # deleted unchecked.
    import encrypted_fs_factory_115 as mod
    names = ('OBJECT_SIZE', 'VTABLE_IMPL', 'VTABLE_WRAPPER', 'VTABLE_FS',
             'GROUP_NAME', 'GROUP_MAP', 'TARGET_MAP', 'CALLBACKS',
             'MANAGER_TYPEINFO', 'MASK64')
    saved = {name: getattr(mod, name) for name in names}
    def refused():
        try:
            mod.create_encrypted_fs(mod.SharedPtr(), mod.SharedPtr(), mod.OutSlot())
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
        mod.GROUP_NAME = ''
        try:
            refused()
        finally:
            mod.GROUP_NAME = saved['GROUP_NAME']
        del mod.VTABLE_IMPL
        try:
            refused()
        finally:
            mod.VTABLE_IMPL = saved['VTABLE_IMPL']
    finally:
        for name, value in saved.items():
            setattr(mod, name, value)
    _status, _obj = mod.create_encrypted_fs(
        mod.SharedPtr(), mod.SharedPtr(), mod.OutSlot())
    assert _status == 0 and _obj.size == 0x40
    assert _obj.vtable == mod.VTABLE_IMPL == 0x64cfca0
    assert _obj.fs_vtable == mod.VTABLE_FS == 0x64cf008
    assert _obj.groups == [('', mod.TARGET_MAP),
                           (mod.GROUP_NAME, mod.GROUP_MAP)]
    assert mod.build_target_record().flags == 0x2400
    assert mod.build_provider_record().flags == 0x400
    assert mod.build_target_record().callbacks == mod.CALLBACKS
    _holder = [None]
    assert mod.manager_op(0, _holder) == 0
    assert _holder == [mod.MANAGER_TYPEINFO]
    assert not mod.SharedPtr(0x100000000, None).is_null()


class PinnedConstantsRefused0945(unittest.TestCase):
    def test_pinned_constants_refused_0945(self):
        _pinned_constants_refused_0945()

if __name__ == "__main__":
    unittest.main()
