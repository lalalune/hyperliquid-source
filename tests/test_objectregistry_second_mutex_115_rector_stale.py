import importlib.util
import pathlib
import sys
import unittest


def _load():
    tools = pathlib.Path(__file__).resolve().parents[1] / "tools"
    if str(tools) not in sys.path:
        sys.path.insert(0, str(tools))
    spec = importlib.util.spec_from_file_location(
        "objectregistry_second_mutex_115", tools / "objectregistry_second_mutex_115.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class RectorStaleTest(unittest.TestCase):
    def test_rector_clears_stale_registrations(self):
        m = _load()
        mem = m.Memory()
        registry = m.Registry(mem, 0x1000)
        registry.ctor()
        registry.add_library("AddLibrary", "enc", "enc-library")
        registry.big_method_register("big-method", "Stats", "stats-library")
        self.assertEqual(registry.names, ["enc", "Stats"])
        registry.ctor()
        self.assertEqual(registry.names, [])
        self.assertEqual(registry.libraries, [])
        self.assertEqual(registry.managed, {})
        self.assertIsNone(registry.parent)
        registry.dispose()
        registry.ctor()
        self.assertFalse(registry.disposed)
        registry.dispose()

    def test_fresh_ctor_add_and_clone(self):
        m = _load()
        mem = m.Memory()
        singleton = m.Registry(mem, 0x1000)
        singleton.ctor()
        singleton.add_library("AddLibrary", "enc", "enc-library")
        self.assertEqual(singleton.names, ["enc"])
        self.assertEqual(singleton.libraries, ["enc-library"])
        clone = m.Registry(mem, 0x2000)
        clone.clone(singleton)
        self.assertIs(clone.parent, singleton)
        self.assertEqual(clone.names, [])
        self.assertEqual(clone.libraries, [])


if __name__ == "__main__":
    unittest.main()
