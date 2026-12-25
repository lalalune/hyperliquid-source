"""Tests for the provider dispatch factory model (node #115).

Bound to work/hl-node-115.bin
(sha256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))

from provider_dispatch_factory_115 import (
    CIPHER_SIZE,
    CONTROL_SIZE,
    CTR_VTABLE_SLOTS,
    CTRL_VTABLE_SLOTS,
    FACTORY,
    GATE_MESSAGE,
    GROUP_NAME,
    K_NOT_SUPPORTED,
    K_OK,
    MAP_BLOCK,
    MAP_BLOCK_ENTRIES,
    MAP_REGISTRY,
    RESET_MESSAGE,
    TYPEINFO_CTRL,
    TYPEINFO_CTR,
    TYPEINFO_ROT13,
    VT_CTRL,
    VT_CTR,
    VT_ROT13,
    ConfigOptions,
    ControlBlock,
    Holder,
    ROT13BlockCipher,
    SharedPtr,
    Status,
    dispatch,
    dispatcher_factory_tail,
    registry_dispatcher,
    string_from_cstr,
    wrapper_id_guard,
)


class TestFactoryGate(unittest.TestCase):
    def test_occupied_holder_is_refused(self):
        holder = Holder(SharedPtr("old-cipher", ControlBlock()))
        status, outcome = dispatch("ROT13", 32, holder)
        self.assertEqual(status.code, K_NOT_SUPPORTED)
        self.assertEqual(status.message, GATE_MESSAGE)
        self.assertEqual(outcome, "gate-error")
        self.assertEqual(holder.cipher.ptr, "old-cipher")

    def test_null_qword_cipher_ptr_is_not_occupied(self):
        # The cipher ptr at +0x20 is a qword: a plain 0 (or
        # 2**64 wrapping to it) is a null shared_ptr, so the
        # gate must not refuse the build/delegate.
        for ptr in (0, 1 << 64):
            holder = Holder(SharedPtr(ptr, None))
            self.assertTrue(holder.cipher.is_null())
            status, outcome = dispatch("CTR", 32, holder)
            self.assertEqual(status.code, K_OK)
            self.assertEqual(outcome, ("delegate", "CTR", 32))

    def test_null_qword_control_is_not_released(self):
        # The control qword at +0x28 spelled plain 0 is null:
        # storing a replacement skips the release instead of
        # dereferencing it.
        holder = Holder(SharedPtr("old", 0))
        holder.store_cipher(SharedPtr("new", ControlBlock()))
        self.assertEqual(holder.cipher.ptr, "new")

    def test_gate_message_is_40_bytes(self):
        self.assertEqual(len(GATE_MESSAGE), 40)


class TestRot13Path(unittest.TestCase):
    def test_builds_cipher_with_block_size(self):
        holder = Holder()
        status, outcome = dispatch("ROT13", 32, holder)
        self.assertEqual(status.code, K_OK)
        kind, cipher, control = outcome
        self.assertEqual(kind, "rot13")
        self.assertEqual(cipher.SIZE, CIPHER_SIZE)
        self.assertEqual(cipher.vtable, VT_ROT13)
        self.assertEqual(cipher.block_size, 32)
        self.assertIs(holder.cipher.ptr, cipher)

    def test_registers_block_size_group(self):
        holder = Holder()
        _, (_, cipher, _) = dispatch("ROT13", 16, holder)
        self.assertEqual(cipher.groups_registered,
                         [(GROUP_NAME, MAP_BLOCK)])
        self.assertEqual(MAP_BLOCK_ENTRIES["block_size"]["type"], 22)
        self.assertEqual(MAP_BLOCK_ENTRIES["block_size"]["flags"], 0x400)

    def test_control_block_is_non_inplace(self):
        holder = Holder()
        _, (_, _, control) = dispatch("ROT13", 32, holder)
        self.assertEqual(control.vtable, VT_CTRL)
        self.assertEqual(control.use_count, 1)
        self.assertEqual(control.weak_count, 1)
        self.assertEqual(CONTROL_SIZE, 0x18)

    def test_old_cipher_is_released(self):
        old_control = ControlBlock(use_count=1)
        holder = Holder(SharedPtr("old", old_control))
        # Gate blocks the build while occupied; clear first, then build.
        holder.cipher = SharedPtr()
        _, _ = dispatch("ROT13", 32, holder)
        self.assertIsNot(holder.cipher.ptr, "old")

    def test_old_control_released_on_replace(self):
        old_control = ControlBlock(use_count=1)
        holder = Holder()
        holder.store_cipher(SharedPtr("old", old_control))
        holder.store_cipher(SharedPtr("new", ControlBlock()))
        self.assertTrue(old_control.destroyed)


class TestDelegatePath(unittest.TestCase):
    def test_non_rot13_delegates(self):
        holder = Holder()
        status, outcome = dispatch("CTR", 32, holder)
        self.assertEqual(status.code, K_OK)
        self.assertEqual(outcome, ("delegate", "CTR", 32))

    def test_other_names_delegate_too(self):
        holder = Holder()
        _, outcome = dispatch("AES", 0, holder)
        self.assertEqual(outcome[0], "delegate")


class TestDispatcher(unittest.TestCase):
    def _configure(self, code=K_OK, message="", out_name="",
                   map_nonempty=False):
        return {"status": Status(code, message), "out_name": out_name,
                "map_nonempty": map_nonempty}

    def test_configure_error_propagates(self):
        holder = Holder()
        status, outcome = registry_dispatcher(
            "CTR", ConfigOptions(), holder,
            self._configure(code=K_NOT_SUPPORTED, message="x"))
        self.assertEqual(status.code, K_NOT_SUPPORTED)
        self.assertEqual(outcome, "configure-error")

    def test_out_name_dispatches_to_factory(self):
        holder = Holder()
        status, outcome = registry_dispatcher(
            "CTR", ConfigOptions(), holder,
            self._configure(out_name="CTR"))
        self.assertEqual(status.code, K_OK)
        self.assertEqual(outcome, ("factory-dispatch", "CTR"))

    def test_nonempty_map_is_reset_error(self):
        holder = Holder()
        status, outcome = registry_dispatcher(
            "CTR", ConfigOptions(), holder,
            self._configure(map_nonempty=True))
        self.assertEqual(status.code, K_NOT_SUPPORTED)
        self.assertEqual(status.message, RESET_MESSAGE)
        self.assertEqual(outcome, "reset-error")

    def test_empty_map_resets_cipher_slot(self):
        control = ControlBlock(use_count=1)
        holder = Holder(SharedPtr("cipher", control))
        status, outcome = registry_dispatcher(
            "CTR", ConfigOptions(), holder, self._configure())
        self.assertEqual(status.code, K_OK)
        self.assertEqual(outcome, "reset-ok")
        self.assertTrue(holder.cipher.is_null())
        # Resetting the slot releases the old cipher: its sole
        # use count drops to zero and the control block is
        # destroyed, as on the replace path.
        self.assertEqual(control.use_count, 0)
        self.assertTrue(control.destroyed)

    def test_reset_releases_control_of_null_ptr_slot(self):
        control = ControlBlock(use_count=1)
        holder = Holder(SharedPtr(None, control))
        status, outcome = registry_dispatcher(
            "CTR", ConfigOptions(), holder, self._configure())
        self.assertEqual(status.code, K_OK)
        self.assertEqual(outcome, "reset-ok")
        self.assertTrue(holder.cipher.is_null())
        self.assertEqual(control.use_count, 0)
        self.assertTrue(control.destroyed)


class TestDispatcherTail(unittest.TestCase):
    def test_code3_swallowed_when_byte01_set(self):
        self.assertEqual(dispatcher_factory_tail(3, 1), "swallow-to-ok")

    def test_code0_null_configure_regardless_of_byte01(self):
        # 0x5ffa98b..0x5ffa9a2: opts_byte_01 != 0 only swallows code 3;
        # code 0 falls through to 0x5ffa9a0 (test %al,%al; je 0x5ffaa38)
        # for both opts_byte_01 == 0 and opts_byte_01 != 0.
        self.assertEqual(dispatcher_factory_tail(0, 0), "null-configure")
        self.assertEqual(dispatcher_factory_tail(0, 1), "null-configure")
        self.assertEqual(dispatcher_factory_tail(0x100, 1), "null-configure")

    def test_other_codes_propagate(self):
        self.assertEqual(dispatcher_factory_tail(1, 1), "propagate")
        self.assertEqual(dispatcher_factory_tail(3, 0), "propagate")
        self.assertEqual(dispatcher_factory_tail(1, 0), "propagate")

    def test_default_config_options_has_byte01_set(self):
        self.assertEqual(ConfigOptions().byte_01(), 1)


class TestWrapperGuard(unittest.TestCase):
    def test_id_case_clears(self):
        self.assertEqual(wrapper_id_guard(2, True, 0), "clear")

    def test_other_cases_forward(self):
        self.assertEqual(wrapper_id_guard(1, True, 0), "forward")
        self.assertEqual(wrapper_id_guard(2, False, 0), "forward")
        self.assertEqual(wrapper_id_guard(2, True, 1), "forward")


class TestNativeWidths(unittest.TestCase):
    def test_block_size_read_as_qword(self):
        holder = Holder()
        _, (_, cipher, _) = dispatch("ROT13", (1 << 64) + 32, holder)
        self.assertEqual(cipher.block_size, 32)
        _, outcome = dispatch("AES", (1 << 64) + 32, Holder())
        self.assertEqual(outcome, ("delegate", "AES", 32))

    def test_gate_never_reads_block_size(self):
        holder = Holder(SharedPtr("old-cipher", ControlBlock()))
        status, outcome = dispatch("ROT13", True, holder)
        self.assertEqual(status.code, K_NOT_SUPPORTED)
        self.assertEqual(outcome, "gate-error")

    def test_bool_block_size_raises(self):
        holder = Holder()
        with self.assertRaises(ValueError):
            dispatch("ROT13", True, holder)
        self.assertTrue(holder.cipher.is_null())

    def test_opts_byte01_read_as_byte(self):
        self.assertEqual(dispatcher_factory_tail(3, 256), "propagate")
        self.assertEqual(dispatcher_factory_tail(0, 256),
                         "null-configure")

    def test_status_code_read_as_byte(self):
        # Wide spellings of the byte-sized Status code wrap to
        # kNotSupported (3) / kOk (0) instead of propagating.
        self.assertEqual(dispatcher_factory_tail(0x103, 1),
                         "swallow-to-ok")
        self.assertEqual(dispatcher_factory_tail(0x100, 0),
                         "null-configure")
        self.assertTrue(Status(0x100).is_ok())
        self.assertFalse(Status(0x103).is_ok())
        self.assertEqual(dispatcher_factory_tail(-253, 1),
                         "swallow-to-ok")
        # Bool/float/int-subclass spellings are not exact codes.
        class Code(int):
            pass
        for bad in (True, 3.0, Code(3)):
            with self.assertRaises(ValueError):
                dispatcher_factory_tail(bad, 1)

    def test_wrapper_guard_reads_qwords(self):
        self.assertEqual(wrapper_id_guard((1 << 64) + 2, True, 1 << 64),
                         "clear")
        self.assertEqual(wrapper_id_guard(1, True, True), "forward")
        with self.assertRaises(ValueError):
            wrapper_id_guard(True, True, 0)


class TestHelpers(unittest.TestCase):
    def test_config_init_defaults(self):
        opts = ConfigOptions()
        self.assertEqual(opts.flags_word, 0x01010100)
        self.assertEqual(opts.delimiter, ";")
        self.assertEqual(opts.plus_0x30, 0x80000)
        self.assertEqual(opts.plus_0x2c, 0xFF)

    def test_string_ctor_sso_boundary(self):
        self.assertFalse(string_from_cstr("ROT13")["heap"])
        self.assertFalse(string_from_cstr("x" * 15)["heap"])
        self.assertTrue(string_from_cstr("x" * 16)["heap"])
        self.assertTrue(
            string_from_cstr("ROT13BlockCipherOptions")["heap"])
        # 0x5ff0333: strlen@plt stops at NUL and counts UTF-8 bytes.
        self.assertEqual(string_from_cstr("abc\x00" + "x" * 20),
                         {"text": "abc", "heap": False})
        self.assertTrue(string_from_cstr("\u00e9" * 8)["heap"])
        # 0x5ffac83: strcmp("ROT13", name) stops at NUL.
        holder_nul = Holder()
        st_nul, out_nul = dispatch("ROT13\x00ignored", 16, holder_nul)
        self.assertEqual(st_nul.code, K_OK)
        self.assertEqual(out_nul[0], "rot13")

    def test_delegate_name_stops_at_first_nul(self):
        # 0x5ffad7c: call 0x5ff0300 (strlen@plt at 0x5ff0333) builds the
        # string passed to 0x5ffa710 from the C-string name.
        for name, want in (("CTR\x00ignored", "CTR"), ("\x00ROT13", ""),
                           ("ROT13x\x00", "ROT13x"), ("CTR", "CTR")):
            holder = Holder()
            status, outcome = dispatch(name, 32, holder)
            self.assertEqual(status.code, K_OK)
            self.assertEqual(outcome, ("delegate", want, 32))
            self.assertTrue(holder.cipher.is_null())

    def test_vtable_slot_21_is_the_factory(self):
        self.assertEqual(CTR_VTABLE_SLOTS[21], FACTORY)
        self.assertEqual(CTR_VTABLE_SLOTS[1], 0x5FF30B0)
        self.assertEqual(CTR_VTABLE_SLOTS[16], 0x5FF1030)
        self.assertEqual(VT_CTR, 0x64CFFB0)

    def test_control_block_vtable_slots(self):
        self.assertEqual(CTRL_VTABLE_SLOTS,
                         [0x5FEFB60, 0x5FEFD10, 0x5FF0580, 0x5FEFD20,
                          0x5FEFC60])

    def test_typeinfo_names(self):
        self.assertEqual(TYPEINFO_CTR,
                         "N7rocksdb21CTREncryptionProviderE")
        self.assertEqual(TYPEINFO_ROT13,
                         "*N7rocksdb12_GLOBAL__N_116ROT13BlockCipherE")
        self.assertIn("Sp_counted_ptr", TYPEINFO_CTRL)
        self.assertIn("ROT13BlockCipher", TYPEINFO_CTRL)

    def test_registry_map(self):
        self.assertEqual(MAP_REGISTRY, 0x6505278)


class TestExactShapes(unittest.TestCase):
    def test_name_and_text_must_be_exact_strings(self):
        class LyingName(str):
            def __eq__(self, other):
                return True

        for bad in (LyingName("CTR"), b"ROT13", ["ROT13"], None):
            with self.assertRaises(ValueError):
                dispatch(bad, 32, Holder())
            with self.assertRaises(ValueError):
                string_from_cstr(bad)
        # The gate arm never reads the name.
        holder = Holder(SharedPtr("old", ControlBlock()))
        self.assertEqual(dispatch(None, True, holder)[1], "gate-error")

    def test_holder_and_control_must_be_exact(self):
        class LyingHolder(Holder):
            pass

        with self.assertRaises(ValueError):
            dispatch("CTR", 32, LyingHolder())
        with self.assertRaises(ValueError):
            Holder("cipher")
        holder = Holder(SharedPtr("old", "control"))
        with self.assertRaises(ValueError):
            holder.store_cipher(SharedPtr())
        self.assertEqual(holder.cipher.ptr, "old")

    def test_configure_must_be_exact_dict(self):
        class Lying(dict):
            pass

        good = {"status": Status(K_OK), "out_name": "",
                "map_nonempty": False}
        for bad in (Lying(good), [good], "configure", {},
                    dict(good, status="ok"),
                    dict(good, out_name=["CTR"]),
                    dict(good, map_nonempty="false")):
            with self.assertRaises(ValueError):
                registry_dispatcher("CTR", ConfigOptions(), Holder(), bad)
        # Unread arms stay unread.
        err = {"status": Status(K_NOT_SUPPORTED, "x")}
        self.assertEqual(
            registry_dispatcher("CTR", ConfigOptions(), Holder(),
                                err)[1], "configure-error")

    def test_deleted_modelled_fields_refuse_cleanly(self):
        # A field deleted after construction crashed raw with
        # AttributeError instead of refusing like every other
        # malformed spelling.
        status = Status()
        del status.code
        with self.assertRaises(ValueError):
            status.is_ok()
        control = ControlBlock()
        del control.use_count
        with self.assertRaises(ValueError):
            control.release()
        ptr = SharedPtr()
        del ptr.ptr
        with self.assertRaises(ValueError):
            ptr.is_null()
        holder = Holder()
        del holder.cipher
        with self.assertRaises(ValueError):
            dispatch("ROT13", 32, holder)
        holder = Holder(SharedPtr("old", ControlBlock()))
        del holder.cipher.control
        with self.assertRaises(ValueError):
            holder.store_cipher(SharedPtr())
        opts = ConfigOptions()
        del opts.byte_0x01
        with self.assertRaises(ValueError):
            opts.byte_01()
        cipher = ROT13BlockCipher(32)
        del cipher.groups_registered
        with self.assertRaises(ValueError):
            cipher.register_group(GROUP_NAME, MAP_BLOCK)

    def test_wrapper_guard_flag_must_be_exact_bool(self):
        for bad in ("false", [0], 2, None):
            with self.assertRaises(ValueError):
                wrapper_id_guard(2, bad, 0)
        self.assertEqual(wrapper_id_guard(1, "false", True), "forward")


class TestControlBlockRelease5d350c0(unittest.TestCase):
    def test_control_block_release_updates_weak_count_per_5d350c0(self):
        # (1, 1) fast path zeroes both counts and destroys the control block.
        cb1 = ControlBlock(1, 1)
        self.assertTrue(cb1.release())
        self.assertEqual((cb1.use_count, cb1.weak_count), (0, 0))
        self.assertTrue(cb1.destroyed)
        # (1, 2) slow path (0x5d35070) drops use -> 0 and weak -> 1 without destroying block.
        cb2 = ControlBlock(1, 2)
        self.assertTrue(cb2.release())
        self.assertEqual((cb2.use_count, cb2.weak_count), (0, 1))
        self.assertFalse(cb2.destroyed)


    def test_numeric_non_int_null_spellings_refused_and_dispose_reloads_weak(self):
        for bad in (False, True, 0.0):
            with self.assertRaises(ValueError):
                dispatch("ROT13", 32, Holder(SharedPtr(bad, None)))
        cb = ControlBlock(use_count=1, weak_count=2)
        def _dispose():
            cb.weak_count = 1
        cb.dispose = _dispose
        self.assertTrue(cb.release())
        self.assertEqual(cb.weak_count, 0)
        self.assertTrue(cb.destroyed)


    def test_holder_init_zero_qword_cipher_as_null(self):
        for np in (0, 1 << 64):
            h = Holder(np)
            self.assertIsNone(h.cipher.control)
        with self.assertRaises(ValueError):
            Holder(False)


if __name__ == "__main__":
    unittest.main()
