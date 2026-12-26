#!/usr/bin/env python3
"""Regression tests for tools/registry_factory_dispatch_115.py encryption registration."""
import importlib.util
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "tools"))
_spec = importlib.util.spec_from_file_location(
    "registry_factory_dispatch_115", os.path.join(ROOT, "tools", "registry_factory_dispatch_115.py"))
mod = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(mod)



def registry():
    reg = mod.ObjectRegistry()
    reg.add_library(mod.encryption_library())
    return reg


class EncryptionRegistration(unittest.TestCase):
    def test_provider_creators_registered_under_provider_type(self):
        reg = registry()
        for name in ("CTR://test", "1://test"):
            rec = mod.lookup(reg, name, mod.TYPE_ENCRYPTION_PROVIDER)
            self.assertIsNotNone(rec, name)

    def test_provider_creators_not_block_ciphers(self):
        reg = registry()
        for name in ("CTR://test", "1://test"):
            self.assertIsNone(
                mod.lookup(reg, name, mod.TYPE_BLOCK_CIPHER), name)
        self.assertIsNotNone(
            mod.lookup(reg, "ROT13:16", mod.TYPE_BLOCK_CIPHER))
        self.assertIsNone(
            mod.lookup(reg, "ROT13:16", mod.TYPE_ENCRYPTION_PROVIDER))

    def test_dispatch_provider_ctr_uses_twin_control_block(self):
        slot = mod.SharedSlot()
        status, slot = mod.dispatch(
            registry(), "CTR://test", slot, mod.DEFAULT_INVOKERS,
            mod.TYPE_ENCRYPTION_PROVIDER)
        self.assertEqual(status.code, mod.K_OK)
        self.assertEqual(slot.object[0], "CTREncryptionProvider")
        self.assertEqual(slot.control.vtable, mod.TWIN_CTRL_VTABLE)

    def test_unknown_invoker_is_value_error(self):
        with self.assertRaises(ValueError):
            mod.dispatch(registry(), "ROT13:16", mod.SharedSlot(), {})


if __name__ == "__main__":
    unittest.main()
