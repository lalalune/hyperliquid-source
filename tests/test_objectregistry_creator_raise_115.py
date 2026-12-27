"""A throwing creator must not leak the temp shared_ptr reference.

AddLibrary/RegisterTTL hold the new library in a stack temp shared_ptr
while the creator runs; unwinding releases it, leaving only the
libraries vector's reference, so dispose reaches the last use.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import objectregistry_lifecycle_115 as m


class CreatorRaiseTest(unittest.TestCase):
    def test_add_library_creator_raise_releases_temp(self):
        registry = m.ObjectRegistry()
        seen = []

        def boom(library, name):
            seen.append(library)
            raise RuntimeError("creator failed")

        with self.assertRaises(RuntimeError):
            registry.add_library("b", boom)
        self.assertEqual(seen[0].cb.use, 1)  # only the vector holds it
        registry.dispose()
        self.assertEqual(seen[0].cb.use, 0)
        self.assertTrue(seen[0].cb.disposed)

    def test_add_library_success_unchanged(self):
        registry = m.ObjectRegistry()
        seen = []
        rc = registry.add_library("a", lambda lib, name: seen.append(lib) or 0)
        self.assertEqual(rc, 0)
        self.assertEqual(seen[0].cb.use, 1)
        registry.dispose()
        self.assertEqual(seen[0].cb.use, 0)


    def test_register_ttl_creator_raise_releases_temp(self):
        seen = []

        def boom(library, name):
            seen.append(library)
            raise RuntimeError("creator failed")

        with self.assertRaises(RuntimeError):
            m.register_ttl(boom)
        self.assertEqual(seen[0].cb.use, 1)


if __name__ == "__main__":
    unittest.main()
