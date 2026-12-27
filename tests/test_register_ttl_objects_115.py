#!/usr/bin/env python3
import importlib.util, os, unittest
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_spec = importlib.util.spec_from_file_location("register_ttl_objects_115", os.path.join(ROOT, "tools", "register_ttl_objects_115.py"))
mod = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(mod)

class CreateLookup(unittest.TestCase):
    def test_ttl_library_after_existing_library(self):
        reg = mod.ObjectRegistry()
        reg.append_library(mod.ObjectLibrary("Other"))
        mod.register_ttl_objects(reg)
        slot = mod.OutSlot()
        obj = mod.create(reg, "MergeOperator", "TtlMergeOperator", slot)
        self.assertIsNotNone(obj)
        self.assertIs(slot.ptr, obj)
    def test_ttl_first_library_still_works(self):
        reg = mod.register_ttl_objects()
        obj = mod.create(reg, "CompactionFilter", "TtlCompactionFilter")
        self.assertIsNotNone(obj)
    def test_unknown_name_returns_none_not_keyerror(self):
        reg = mod.register_ttl_objects()
        lib = reg.libraries.items[0]
        creator = dict(mod.CREATORS["MergeOperator"])
        lib.register("Unknown", mod.FactoryEntry("Unknown", "TtlMergeOperator", creator))
        self.assertIsNone(mod.create(reg, "Unknown", "TtlMergeOperator", mod.OutSlot()))
    def test_functor_is_16_zero_bytes(self):
        reg = mod.register_ttl_objects()
        entry = reg.libraries.items[0].find_factory("MergeOperator")[0]
        self.assertEqual(entry.functor, bytes(16))
if __name__ == "__main__":
    unittest.main()
