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


class TestExactShapes0415(unittest.TestCase):
    def test_pinned_tables_frozen(self):
        with self.assertRaises(TypeError):
            MAP_ENTRIES[GROUP_MAP]["provider"]["flags"] = 0
        with self.assertRaises(TypeError):
            REGISTRY["EncryptedFileSystem"]["factory"] = 0
        self.assertEqual(MAP_ENTRIES[GROUP_MAP]["provider"]["flags"],
                         0x400)

    def test_shared_ptr_shape_and_single_release(self):
        with self.assertRaises(ValueError):
            SharedPtr("fs")  # token without a control block
        with self.assertRaises(ValueError):
            SharedPtr(None, ControlBlock())  # control without a token
        with self.assertRaises(ValueError):
            SharedPtr(True, ControlBlock())
        control = ControlBlock(use_count=2)
        ptr = SharedPtr("fs", control)
        self.assertFalse(ptr.release())
        self.assertTrue(ptr.is_null())
        self.assertFalse(ptr.release())  # no second decrement
        self.assertEqual(control.use_count, 1)
        with self.assertRaises(ValueError):
            ControlBlock(use_count=0).release()  # would wrap the dword

    def test_malformed_cipher_leaks_no_wrapped_bump(self):
        control = ControlBlock(use_count=1)
        wrapped = SharedPtr("fs", control)
        with self.assertRaises(ValueError):
            create_encrypted_fs(wrapped, "cipher", OutSlot())
        self.assertEqual(control.use_count, 1)
        with self.assertRaises(ValueError):
            create_encrypted_fs(wrapped, SharedPtr(), {0: None})
        self.assertEqual(control.use_count, 1)

    def test_second_destroy_refuses_without_double_release(self):
        cipher_control = ControlBlock(use_count=1)
        wrapped_control = ControlBlock(use_count=1)
        _, obj = create_encrypted_fs(
            SharedPtr("w", wrapped_control),
            SharedPtr("c", cipher_control), OutSlot())
        obj.destroy()
        self.assertEqual((cipher_control.use_count,
                          wrapped_control.use_count), (1, 1))
        log = list(obj.destroy_log)
        with self.assertRaises(ValueError):
            obj.destroy()
        with self.assertRaises(ValueError):
            obj.deleting_destroy()
        self.assertEqual(obj.destroy_log, log)
        self.assertEqual((cipher_control.use_count,
                          wrapped_control.use_count), (1, 1))

    def test_out_slot_self_store_and_destroyed_old_refuse(self):
        slot = OutSlot()
        _, obj = create_encrypted_fs(SharedPtr(), SharedPtr(), slot)
        with self.assertRaises(ValueError):
            slot.store(obj)
        self.assertIs(slot.current, obj)
        self.assertFalse(obj.destroyed)
        obj.destroy()
        with self.assertRaises(ValueError):
            create_encrypted_fs(SharedPtr(), SharedPtr(), slot)
        self.assertIs(slot.current, obj)

    def test_registered_fail_and_manager_holder_exact(self):
        slot = OutSlot()
        with self.assertRaises(ValueError):
            create_registered_encrypted_fs(slot, [""], fail=1)
        with self.assertRaises(ValueError):
            create_registered_encrypted_fs(slot, {0: ""}, fail=True)
        self.assertIsNone(slot.current)
        # The error string stays unread on the success arm.
        obj = create_registered_encrypted_fs(OutSlot(), {0: ""})
        self.assertIsNotNone(obj)
        with self.assertRaises(ValueError):
            manager_op(0, {0: None})
        with self.assertRaises(ValueError):
            manager_op(1, [None, None], 0xF00D)
        # The holder stays unread on the non-storing arm.
        self.assertEqual(manager_op(2, {0: None}), 0)

    def test_option_record_rewrite_refuses(self):
        record = build_provider_record()
        record.type = 23
        with self.assertRaises(ValueError):
            record.pack()
        record = build_provider_record()
        record.flags = 0
        with self.assertRaises(ValueError):
            record.pack()
        self.assertEqual(build_provider_record().pack(), 0x100000016)


if __name__ == "__main__":
    unittest.main()
