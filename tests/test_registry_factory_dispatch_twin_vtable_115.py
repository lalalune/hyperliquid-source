"""Twin dispatch control-block vtable regression (node #115).

0x5ff9fe0 (BlockCipher) and 0x5ffb250 (EncryptionProvider) are separate
template instantiations and store different _Sp_counted_ptr vtables:

    5ffa131: lea 0x4d6050(%rip),%rdx  # 64d0188
    5ffa13f: add $0x10,%rdx           -> 0x64d0198
    5ffb388: lea 0x4d4e31(%rip),%rdx  # 64d01c0
    5ffb396: add $0x10,%rdx           -> 0x64d01d0
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tools"))

from registry_factory_dispatch_115 import (
    DEFAULT_INVOKERS,
    K_OK,
    TYPE_BLOCK_CIPHER,
    TYPE_ENCRYPTION_PROVIDER,
    ControlBlock,
    FactoryEntry,
    ObjectLibrary,
    ObjectRegistry,
    SharedSlot,
    dispatch,
)


def dispatched_control(type_name, slot=None):
    library = ObjectLibrary("encryption")
    library.entries[type_name] = [
        FactoryEntry("CTR", [("://test", 2)], 0x5FF6D60, 0x5FEFA50)]
    registry = ObjectRegistry()
    registry.add_library(library)
    slot = SharedSlot() if slot is None else slot
    status, out = dispatch(registry, "CTR", slot, DEFAULT_INVOKERS,
                           type_name=type_name)
    assert status.code == K_OK
    return out.control


class TestTwinControlVtable(unittest.TestCase):
    def test_encryption_provider_vtable(self):
        control = dispatched_control(TYPE_ENCRYPTION_PROVIDER)
        self.assertEqual(control.vtable, 0x64D01D0)
        self.assertEqual((control.use_count, control.weak_count), (1, 1))

    def test_block_cipher_vtable_unchanged(self):
        self.assertEqual(dispatched_control(TYPE_BLOCK_CIPHER).vtable,
                         0x64D0198)

    def test_encryption_provider_replacement_releases_old(self):
        slot = SharedSlot()
        old = dispatched_control(TYPE_ENCRYPTION_PROVIDER, slot)
        new = dispatched_control(TYPE_ENCRYPTION_PROVIDER, slot)
        self.assertIsNot(new, old)
        self.assertTrue(old.destroyed)
        self.assertEqual(new.vtable, 0x64D01D0)

    def test_default_control_block_is_block_cipher(self):
        self.assertEqual(ControlBlock("p").vtable, 0x64D0198)


if __name__ == "__main__":
    unittest.main()
